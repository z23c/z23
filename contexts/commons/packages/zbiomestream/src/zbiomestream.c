/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zbs_internal.h"

#include <string.h>

int zbs_stream_bind(struct zbs_stream *stream, const struct zbs_world *world,
                    const struct zbs_buffers *buffers)
{
    int st;
    if (!stream || !world || !buffers)
        return ZBS_ERR_NULL;
    st = zbs_world_ok(world);
    if (st)
        return st;
    st = zbs_buffers_ok(world, buffers);
    if (st)
        return st;
    memset(stream, 0, sizeof *stream);
    stream->world = *world;
    stream->buf = *buffers;
    return ZBS_OK;
}

const struct zbs_tile *zbs_find_tile(const struct zbs_stream *stream, int32_t tx, int32_t tz)
{
    uint32_t i;
    if (!stream)
        return 0;
    for (i = 0; i < stream->tile_count; i++) {
        if (stream->buf.tiles[i].tx == tx && stream->buf.tiles[i].tz == tz)
            return &stream->buf.tiles[i];
    }
    return 0;
}

uint64_t zbs_digest(const struct zbs_stream *stream)
{
    uint64_t hash = UINT64_C(14695981039346656037);
    uint32_t i;
    if (!stream)
        return 0;
    hash = zbs_fnv_u32(hash, stream->tile_count);
    hash = zbs_fnv_u32(hash, stream->instance_used);
    for (i = 0; i < stream->tile_count; i++) {
        const struct zbs_tile *tile = &stream->buf.tiles[i];
        hash = zbs_fnv_u32(hash, (uint32_t)tile->tx);
        hash = zbs_fnv_u32(hash, (uint32_t)tile->tz);
        hash = zbs_fnv_u32(hash, tile->detail);
        hash = zbs_fnv_u32(hash, tile->count);
        hash = zbs_fnv_bytes(hash, &tile->content, sizeof tile->content);
    }
    for (i = 0; i < stream->instance_used; i++)
        hash = zbs_hash_draw_state(hash, &stream->buf.instances[i]);
    return hash;
}

static void take_snap(const struct zbs_stream *stream, struct zbs_snap *snap)
{
    uint32_t i;
    memset(snap, 0, sizeof *snap);
    snap->count = stream->tile_count;
    snap->time = stream->wind_time;
    for (i = 0; i < stream->tile_count && i < ZBS_TILE_MAX; i++)
        snap->tile[i] = stream->buf.tiles[i];
}

int zbs_update(struct zbs_stream *stream, double cam_x, double cam_y, double cam_z,
               double wind_time)
{
    struct zbs_plan plan;
    struct zbs_snap snap;
    int st;
    if (!stream)
        return ZBS_ERR_NULL;
    st = zbs_camera_ok(cam_x, cam_y, cam_z, wind_time);
    if (st)
        return st;
    st = zbs_world_ok(&stream->world);
    if (st)
        return st;
    st = zbs_plan_ring(stream, cam_x, cam_z, &plan);
    if (st)
        return st;
    take_snap(stream, &snap);
    st = zbs_commit(stream, &plan);
    if (st) {
        zbs_restore(stream, &snap);
        return st;
    }
    st = zbs_apply_wind(stream, wind_time);
    if (st) {
        zbs_restore(stream, &snap);
        return st;
    }
    stream->cam_x = cam_x;
    stream->cam_y = cam_y;
    stream->cam_z = cam_z;
    stream->wind_time = wind_time;
    return ZBS_OK;
}
