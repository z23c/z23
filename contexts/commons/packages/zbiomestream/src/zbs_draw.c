/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zbs_internal.h"

#include <math.h>
#include <string.h>

static int output_ok(const zins_output *o, uint32_t need, uint32_t buckets)
{
    if (!o || !o->ids || !o->items || !o->cursor || !o->draw_key || !o->draw)
        return ZBS_ERR_NULL;
    if (o->capacity < need || o->buckets < buckets)
        return ZBS_ERR_CAPACITY;
    return ZBS_OK;
}

static void fill_geometry(zins_geometry *geo)
{
    uint32_t mesh, lod;
    for (mesh = 0; mesh < ZVG_KIND_COUNT; mesh++) {
        for (lod = 0; lod < 4u; lod++) {
            uint32_t slot = mesh * 4u + lod;
            geo[slot].index_count = (4u - lod) * 3u;
            geo[slot].first_index = slot * 12u;
            geo[slot].vertex_offset = (int32_t)mesh;
        }
    }
    /* The screen-size selector may choose any slot for a far-band tree. */
    for (lod = 0; lod < 4u; lod++)
        geo[ZBS_MESH_IMPOSTOR * 4u + lod] = geo[ZVG_KIND_TREE * 4u + ZBS_LOD_IMPOSTOR];
}

static float plant_radius(const struct zbs_instance *p)
{
    float rad = p->scale * (p->kind == ZVG_KIND_TREE ? 3.f : 1.2f);
    if (rad < 0.4f)
        return 0.4f;
    return rad;
}

static void count_lod(const struct zbs_instance *p, struct zbs_draw_stats *st)
{
    if (p->lod == ZBS_LOD_HERO)
        st->full_count++;
    else if (p->lod == ZBS_LOD_MID)
        st->mid_count++;
    else if (p->lod == ZBS_LOD_LOW)
        st->low_count++;
    else
        st->impostor_count++;
    if (p->kind == ZVG_KIND_GRASS && p->lod == ZBS_LOD_HERO)
        st->hero_grass_count++;
    if (p->kind == ZVG_KIND_TREE && p->lod == ZBS_LOD_HERO)
        st->hero_tree_count++;
    if (p->kind == ZVG_KIND_SHRUB && p->lod <= ZBS_LOD_LOW)
        st->shrub_count++;
}

static int push_one(struct zbs_stream *s, const struct zbs_instance *p, uint32_t *n,
                    struct zbs_draw_stats *st)
{
    uint32_t i;
    if (p->lod > ZBS_LOD_IMPOSTOR)
        return ZBS_OK;
    if (*n >= s->buf.instance_cap)
        return ZBS_ERR_CAPACITY;
    i = *n;
    s->buf.ix[i] = p->x;
    s->buf.iy[i] = p->y;
    s->buf.iz[i] = p->z;
    s->buf.ir[i] = plant_radius(p);
    s->buf.mesh_id[i] = p->lod == ZBS_LOD_IMPOSTOR ? ZBS_MESH_IMPOSTOR : p->kind;
    s->buf.material_id[i] = 0;
    count_lod(p, st);
    (*n)++;
    return ZBS_OK;
}

static void grow(float v, float *mn, float *mx)
{
    if (v < *mn)
        *mn = v;
    if (v > *mx)
        *mx = v;
}

static zins_sphere sphere_of(const struct zbs_stream *s, uint32_t begin, uint32_t count)
{
    float minx = s->buf.ix[begin];
    float maxx = minx;
    float miny = s->buf.iy[begin];
    float maxy = miny;
    float minz = s->buf.iz[begin];
    float maxz = minz;
    float maxr = s->buf.ir[begin];
    float dx, dy, dz, rad;
    uint32_t i;
    for (i = 1; i < count; i++) {
        uint32_t at = begin + i;
        grow(s->buf.ix[at], &minx, &maxx);
        grow(s->buf.iy[at], &miny, &maxy);
        grow(s->buf.iz[at], &minz, &maxz);
        if (s->buf.ir[at] > maxr)
            maxr = s->buf.ir[at];
    }
    dx = maxx - minx;
    dy = maxy - miny;
    dz = maxz - minz;
    rad = 0.5f * sqrtf(dx * dx + dy * dy + dz * dz) + maxr + 0.25f;
    return (zins_sphere){0.5f * (minx + maxx), 0.5f * (miny + maxy), 0.5f * (minz + maxz), rad};
}

static int emit_tile(struct zbs_stream *s, const struct zbs_tile *tile, uint32_t *n,
                     uint32_t *clusters, struct zbs_draw_stats *st)
{
    uint32_t before = *n;
    uint32_t i;
    for (i = 0; i < tile->count; i++) {
        int status = push_one(s, &s->buf.instances[tile->begin + i], n, st);
        if (status)
            return status;
    }
    if (*n == before)
        return ZBS_OK;
    s->buf.clusters[*clusters] = sphere_of(s, before, *n - before);
    (*clusters)++;
    s->buf.cluster_start[*clusters] = *n;
    return ZBS_OK;
}

static int emit_all(struct zbs_stream *s, uint32_t *emitted, uint32_t *clusters,
                    struct zbs_draw_stats *st)
{
    uint32_t i;
    *emitted = 0;
    *clusters = 0;
    s->buf.cluster_start[0] = 0;
    for (i = 0; i < s->tile_count; i++) {
        int status = emit_tile(s, &s->buf.tiles[i], emitted, clusters, st);
        if (status)
            return status;
    }
    return ZBS_OK;
}

static void clear_counts(zins_output *out)
{
    out->visible = out->draws = out->clusters_skipped = out->tested = 0;
    out->authored_triangles = out->submitted_triangles = 0;
}

int zbs_pack(struct zbs_stream *stream, const zins_view *view, zins_output *out,
             struct zbs_draw_stats *stats)
{
    struct zbs_draw_stats local;
    zins_world world;
    uint32_t emitted = 0, clusters = 0;
    int st;
    if (!stream || !view || !out || !stats)
        return ZBS_ERR_NULL;
    if (!stream->buf.ix || !stream->buf.geometry || !stream->buf.clusters)
        return ZBS_ERR_STATE;
    memset(&local, 0, sizeof local);
    if (!stream->instance_used) {
        clear_counts(out);
        *stats = local;
        return ZBS_OK;
    }
    st = emit_all(stream, &emitted, &clusters, &local);
    if (st)
        return st;
    if (!emitted) {
        clear_counts(out);
        *stats = local;
        return ZBS_OK;
    }
    st = output_ok(out, emitted, ZBS_DRAW_BUCKETS);
    if (st)
        return st;
    fill_geometry(stream->buf.geometry);
    memset(&world, 0, sizeof world);
    world.count = emitted;
    world.clusters = clusters;
    world.meshes = ZBS_MESH_COUNT;
    world.materials = 1;
    world.x = stream->buf.ix;
    world.y = stream->buf.iy;
    world.z = stream->buf.iz;
    world.radius = stream->buf.ir;
    world.mesh_id = stream->buf.mesh_id;
    world.material_id = stream->buf.material_id;
    world.cluster_sphere = stream->buf.clusters;
    world.start = stream->buf.cluster_start;
    world.geometry = stream->buf.geometry;
    if (!zins_cull(&world, view, out))
        return ZBS_ERR_STATE;
    local.visible = out->visible;
    local.draws = out->draws;
    *stats = local;
    return ZBS_OK;
}
