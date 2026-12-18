/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zaw_internal.h"

#include <math.h>
#include <string.h>

void zaw_pose(const zaw_session *s, uint32_t slot, uint32_t tick, double out[3])
{
    const zwe_entity *e = &s->world.entities[slot];
    out[0] = e->transform.position[0];
    out[1] = e->transform.position[1];
    out[2] = e->transform.position[2];
    if (s->meta_live[slot].kind == ZAW_KIND_VEHICLE)
        out[0] += (double)tick * 0.25;
    if (s->meta_live[slot].kind == ZAW_KIND_CHARACTER)
        out[1] += (double)(tick & 15u) * 0.0625;
}

static double zaw_bound_pos(double p)
{
    if (!isfinite(p))
        return 0.0;
    if (p > 1.0e6)
        return 1.0e6;
    if (p < -1.0e6)
        return -1.0e6;
    return p;
}

static int64_t zaw_quant(double p)
{
    return (int64_t)(zaw_bound_pos(p) * 256.0);
}

uint64_t zaw_hash_tick(const zaw_session *s, uint32_t tick)
{
    struct zcontract_digest digest;
    zcontract_digest_init(&digest);
    zcontract_digest_update(&digest, &tick, sizeof tick);
    for (uint32_t i = 0; i < ZAW_ENTS; ++i) {
        double p[3];
        int64_t q[3];
        if (!s->world.entities[i].live)
            continue;
        zaw_pose(s, i, tick, p);
        q[0] = zaw_quant(p[0]);
        q[1] = zaw_quant(p[1]);
        q[2] = zaw_quant(p[2]);
        zcontract_digest_update(&digest, q, sizeof q);
    }
    return zcontract_digest_finish(&digest);
}

static int zaw_inside(double x, double z, int *px, int *pz)
{
    if (x < 0.0 || z < 0.0 || x >= (double)ZAW_FB || z >= (double)ZAW_FB)
        return 0;
    *px = (int)x;
    *pz = (int)z;
    return 1;
}

static void zaw_render(const zaw_session *s, uint32_t tick, zaw_snap *snap)
{
    struct zcontract_digest digest;
    memset(snap, 0, sizeof *snap);
    snap->tick = tick;
    snap->used = 1;
    for (uint32_t i = 0; i < ZAW_ENTS; ++i) {
        double p[3];
        int px, pz;
        if (!s->world.entities[i].live)
            continue;
        zaw_pose(s, i, tick, p);
        snap->pose[i][0] = zaw_quant(p[0]);
        snap->pose[i][1] = zaw_quant(p[1]);
        snap->pose[i][2] = zaw_quant(p[2]);
        if (!zaw_inside(p[0], p[2], &px, &pz))
            continue;
        snap->fb[(uint32_t)pz * ZAW_FB + (uint32_t)px] =
            (uint8_t)(s->meta_live[i].kind * 17u);
        snap->visible++;
    }
    zcontract_digest_init(&digest);
    zcontract_digest_update(&digest, snap->fb, sizeof snap->fb);
    snap->checksum = zcontract_digest_finish(&digest);
}

static zaw_err zaw_store_snap(zaw_session *s, const zaw_snap *snap, zaw_result *out)
{
    if (s->snap_count == ZAW_SNAPS)
        return ZAW_ERR_CAPACITY;
    s->snaps[s->snap_count] = *snap;
    s->snap_count++;
    out->snap = s->snap_count;
    return ZAW_OK;
}

static void zaw_snap_result(const zaw_snap *snap, zaw_result *out)
{
    out->checksum = snap->checksum;
    out->visible = snap->visible;
    out->count = snap->tick;
}

zaw_err zaw_op_simulate(zaw_session *s, const zaw_request *r, zaw_result *out)
{
    if (s->tx)
        return ZAW_ERR_STATE;
    if (r->ticks < 1 || r->ticks > 10000u)
        return ZAW_ERR_ARG;
    s->sim_tick += r->ticks;
    out->count = s->sim_tick;
    out->checksum = zaw_hash_tick(s, s->sim_tick);
    out->digest = zaw_digest(s);
    return ZAW_OK;
}

zaw_err zaw_op_capture(zaw_session *s, const zaw_request *r, zaw_result *out)
{
    zaw_snap snap;
    zaw_err err;
    (void)r;
    if (s->tx)
        return ZAW_ERR_STATE;
    zaw_render(s, s->sim_tick, &snap);
    zaw_snap_result(&snap, out);
    err = zaw_store_snap(s, &snap, out);
    out->digest = zaw_digest(s);
    return err;
}

static uint64_t zaw_abs_sq(int64_t d)
{
    uint64_t m = (uint64_t)(d < 0 ? -d : d);
    return m * m;
}

static uint32_t zaw_pose_sum(const zaw_snap *a, const zaw_snap *b)
{
    uint64_t sum = 0;
    for (uint32_t i = 0; i < ZAW_ENTS; ++i) {
        for (int k = 0; k < 3; ++k) {
            uint64_t sq = zaw_abs_sq(a->pose[i][k] - b->pose[i][k]);
            sum = sum > UINT64_MAX - sq ? UINT64_MAX : sum + sq;
        }
    }
    return sum > UINT32_MAX ? UINT32_MAX : (uint32_t)sum;
}

static uint32_t zaw_fb_same(const zaw_snap *a, const zaw_snap *b)
{
    uint32_t same = 0;
    for (uint32_t i = 0; i < ZAW_FB * ZAW_FB; ++i)
        if (a->fb[i] == b->fb[i])
            ++same;
    return same;
}

static const zaw_snap *zaw_snap_at(const zaw_session *s, uint64_t id)
{
    if (!id || id > s->snap_count)
        return 0;
    return &s->snaps[id - 1];
}

zaw_err zaw_op_compare(zaw_session *s, const zaw_request *r, zaw_result *out)
{
    const zaw_snap *a = zaw_snap_at(s, r->target);
    const zaw_snap *b = zaw_snap_at(s, r->target_b);
    uint32_t same;
    uint32_t live;
    if (!a || !b)
        return ZAW_ERR_ARG;
    live = zaw_count(s->world.entities);
    out->pose_sum = zaw_pose_sum(a, b);
    same = zaw_fb_same(a, b);
    out->match_milli = same * 1000u / (ZAW_FB * ZAW_FB);
    out->match = (double)same / (double)(ZAW_FB * ZAW_FB);
    out->rms = live ? sqrt((double)out->pose_sum / (double)live) / 256.0 : 0.0;
    out->delta_entities = (int32_t)b->visible - (int32_t)a->visible;
    out->visible = b->visible;
    out->checksum = a->checksum ^ b->checksum;
    out->count = a->visible;
    return ZAW_OK;
}
