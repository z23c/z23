/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zsw_internal.h"
#include "zacoustics/zacoustics.h"

#include <math.h>
#include <string.h>

void zsw_seat(zsw_world *w)
{
    w->graph.cells = w->cells;
    w->graph.portals = w->doors;
    w->graph.cell_cap = ZSW_MAX_ROOMS;
    w->graph.portal_cap = ZSW_MAX_PORTALS;
}

int zsw_num_ok(double x)
{
    return isfinite(x);
}

int zsw_v3_ok(zsw_v3 v)
{
    return isfinite(v.x) && isfinite(v.y) && isfinite(v.z);
}

zsw_status zsw_ready(zsw_world *w)
{
    if (!w) return ZSW_ERR_ARG;
    if (!(w->rate >= 8000.0 && w->rate <= 192000.0)) return ZSW_ERR_STATE;
    zsw_seat(w);
    return ZSW_OK;
}

void zsw_scene_of(const zsw_world *w, zspa_scene *scene)
{
    memset(scene, 0, sizeof *scene);
    scene->rate = w->rate;
    scene->sound_mps = 343.0;
    scene->head_m = 0.18;
    scene->ear.pos.x = w->ear.pos.x;
    scene->ear.pos.y = w->ear.pos.y;
    scene->ear.pos.z = w->ear.pos.z;
    scene->ear.vel.x = w->ear.vel.x;
    scene->ear.vel.y = w->ear.vel.y;
    scene->ear.vel.z = w->ear.vel.z;
    scene->ear.forward.x = w->ear.forward.x;
    scene->ear.forward.y = w->ear.forward.y;
    scene->ear.forward.z = w->ear.forward.z;
    scene->ear.up.x = w->ear.up.x;
    scene->ear.up.y = w->ear.up.y;
    scene->ear.up.z = w->ear.up.z;
}

const char *zsw_status_name(zsw_status status)
{
    switch (status) {
    case ZSW_OK: return "ok";
    case ZSW_ERR_ARG: return "bad-argument";
    case ZSW_ERR_RANGE: return "out-of-range";
    case ZSW_ERR_ID: return "bad-id";
    case ZSW_ERR_FULL: return "full";
    case ZSW_ERR_STATE: return "bad-state";
    default: return "unknown";
    }
}

zsw_status zsw_digest(const double *samples, size_t count, uint64_t *out)
{
    uint64_t digest;
    if (!samples || !out) return ZSW_ERR_ARG;
    if (count == 0 || count > (size_t)ZSW_MAX_FRAMES * 2) return ZSW_ERR_RANGE;
    if (!zaco_digest(samples, count, &digest)) return ZSW_ERR_ARG;
    *out = digest;
    return ZSW_OK;
}

static int rate_ok(double rate)
{
    if (!zsw_num_ok(rate) || rate < 8000.0 || rate > 192000.0) return 0;
    return rate == floor(rate);
}

static int prime_filters(zsw_world *w)
{
    if (!zspa_lowpass_coeff(180.0, w->rate, &w->lp_c[0])) return 0;
    if (!zspa_lowpass_coeff(900.0, w->rate, &w->lp_c[1])) return 0;
    return zspa_lowpass_coeff(3200.0, w->rate, &w->lp_c[2]);
}

static int prime_reverb(zsw_world *w)
{
    unsigned rate = (unsigned)w->rate;
    if (!zreverb_init(&w->wet[0], rate, 0.40, 0.16, ZREVERB_HADAMARD, 0.12))
        return 0;
    return zreverb_init(&w->wet[1], rate, 0.40, 0.16, ZREVERB_HOUSEHOLDER, 0.12);
}

zsw_status zsw_init(zsw_world *w, double rate)
{
    uint32_t i;
    if (!w || !rate_ok(rate)) return ZSW_ERR_ARG;
    memset(w, 0, sizeof *w);
    w->rate = rate;
    w->listener_room = -1;
    w->tuned[0] = -1;
    w->tuned[1] = -1;
    if (zprt_graph_init(&w->graph, w->cells, ZSW_MAX_ROOMS, w->doors,
                        ZSW_MAX_PORTALS) != ZPRT_OK)
        return ZSW_ERR_STATE;
    if (!prime_filters(w) || !prime_reverb(w)) return ZSW_ERR_STATE;
    for (i = 0; i < ZSW_MAX_EMITTERS; ++i)
        w->noise[i] = 0xA5A5u ^ (i * 0x9E3779B9u);
    return ZSW_OK;
}
