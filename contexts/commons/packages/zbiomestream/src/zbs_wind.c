/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zbs_internal.h"
#include <math.h>
#include <string.h>

static int advance_gust(zw_gust *gust, double start, double time)
{
    const double speed = 6.0, length = 25.0;
    double dt = time - start;
    double normal;
    if (dt <= 0.0)
        return ZBS_OK;
    /* Scale the smooth forcing by the ratio of the filter's step response
     * to its noise gain, so small time steps do not amplify the gust. */
    normal = (0.5 + 0.35 * sin((start + dt * 0.5) / 3.0))
        * sqrt(tanh(dt * speed / (2.0 * length)));
    if (!zw_step(gust, ZW_DRYDEN, dt, speed, length, 1.5, &normal, 1))
        return ZBS_ERR_STATE;
    return ZBS_OK;
}

static double canopy_height(const struct zbs_instance *p)
{
    /* The species table supplies scale but no unscaled model height. */
    static const double species_height[ZVG_KIND_COUNT] = {
        [ZVG_KIND_TREE] = 12.0, [ZVG_KIND_SHRUB] = 2.0, [ZVG_KIND_GRASS] = 0.6
    };
    return fmin(80.0, fmax(0.5, species_height[p->kind] * p->scale));
}

static int sample_dir(const struct zbs_instance *p, uint64_t seed, double time, double *dx,
                      double *dz, double *vy)
{
    zw_wall wall;
    zw_vec vel;
    double speed = 0;
    double height = canopy_height(p);
    memset(&wall, 0, sizeof wall);
    if (!zw_curl((zw_vec){p->x / 48.0, height / 48.0, p->z / 48.0}, time, seed, wall, &vel))
        return ZBS_ERR_STATE;
    if (!zw_log_wind(height, 0.25, 0.4, 0.41, &speed))
        return ZBS_ERR_STATE;
    *dx = vel.x + speed * 0.05;
    *dz = vel.z + speed * 0.02;
    *vy = vel.y;
    return ZBS_OK;
}

static int bend_of(const struct zbs_instance *p, double time, float gust, float dir_x,
                   float dir_z, struct zvg_bend *bend)
{
    struct zvg_instance inst;
    struct zvg_wind wind;
    memset(&inst, 0, sizeof inst);
    inst.x = p->x;
    inst.y = p->y;
    inst.z = p->z;
    inst.scale = p->scale;
    inst.stiffness = p->stiffness;
    inst.gust_phase = p->gust_phase;
    inst.kind = p->kind;
    wind.dir_x = dir_x;
    wind.dir_z = dir_z;
    wind.gust = gust;
    wind.time = (float)time;
    return zvg_wind_bend(&inst, &wind, bend) == ZVG_OK ? ZBS_OK : ZBS_ERR_STATE;
}

static int sway_one(struct zbs_instance *p, uint64_t seed, double time, float gust)
{
    double dx = 0, dz = 0, vy = 0;
    struct zvg_bend bend;
    int st = sample_dir(p, seed, time, &dx, &dz, &vy);
    if (st)
        return st;
    st = bend_of(p, time, gust, (float)dx, (float)dz, &bend);
    if (st)
        return st;
    p->sway_x = bend.x;
    p->sway_y = bend.y + (float)vy * 0.01f;
    p->sway_z = bend.z;
    return ZBS_OK;
}

int zbs_apply_wind(struct zbs_stream *stream, double time)
{
    zw_gust next = stream->gust;
    float gust;
    uint32_t i;
    int st = advance_gust(&next, stream->wind_time, time);
    if (st)
        return st;
    gust = (float)next.value;
    for (i = 0; i < stream->instance_used; i++) {
        struct zbs_instance *p = &stream->buf.instances[i];
        if (p->lod > ZBS_LOD_IMPOSTOR)
            continue;
        st = sway_one(p, stream->world.world_seed, time, gust);
        if (st)
            return st;
    }
    stream->gust = next;
    return ZBS_OK;
}
