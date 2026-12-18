/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zbs_internal.h"

#include <math.h>
#include <string.h>

static const uint64_t zbs_fnv_basis = UINT64_C(14695981039346656037);
static const uint64_t zbs_fnv_prime = UINT64_C(1099511628211);

uint64_t zbs_fnv_bytes(uint64_t hash, const void *bytes, size_t size)
{
    const unsigned char *p = bytes;
    size_t i;
    for (i = 0; i < size; i++) {
        hash ^= p[i];
        hash *= zbs_fnv_prime;
    }
    return hash;
}

uint64_t zbs_fnv_u32(uint64_t hash, uint32_t value)
{
    return zbs_fnv_bytes(hash, &value, sizeof value);
}

static uint64_t mix64(uint64_t x)
{
    x += UINT64_C(0x9e3779b97f4a7c15);
    x = (x ^ (x >> 30)) * UINT64_C(0xbf58476d1ce4e5b9);
    x = (x ^ (x >> 27)) * UINT64_C(0x94d049bb133111eb);
    return x ^ (x >> 31);
}

static uint64_t tile_seed(uint64_t world, int32_t tx, int32_t tz)
{
    uint64_t h = mix64(world ^ UINT64_C(0x5a42494f));
    h = mix64(h ^ (uint32_t)tx);
    return mix64(h ^ (uint32_t)tz);
}

static uint64_t make_uid(uint64_t world, int32_t tx, int32_t tz, uint32_t index)
{
    uint64_t h = tile_seed(world, tx, tz);
    return mix64(h ^ ((uint64_t)index + 1u));
}

static uint64_t hash_instance(uint64_t hash, const struct zbs_instance *p)
{
    hash = zbs_fnv_bytes(hash, &p->uid, sizeof p->uid);
    hash = zbs_fnv_bytes(hash, &p->x, sizeof p->x);
    hash = zbs_fnv_bytes(hash, &p->y, sizeof p->y);
    hash = zbs_fnv_bytes(hash, &p->z, sizeof p->z);
    hash = zbs_fnv_bytes(hash, &p->yaw, sizeof p->yaw);
    hash = zbs_fnv_bytes(hash, &p->scale, sizeof p->scale);
    hash = zbs_fnv_bytes(hash, &p->species, sizeof p->species);
    hash = zbs_fnv_bytes(hash, &p->kind, sizeof p->kind);
    hash = zbs_fnv_bytes(hash, &p->stiffness, sizeof p->stiffness);
    hash = zbs_fnv_bytes(hash, &p->gust_phase, sizeof p->gust_phase);
    return hash;
}

uint64_t zbs_hash_draw_state(uint64_t hash, const struct zbs_instance *p)
{
    hash = zbs_fnv_bytes(hash, &p->lod, sizeof p->lod);
    hash = zbs_fnv_bytes(hash, &p->sway_x, sizeof p->sway_x);
    hash = zbs_fnv_bytes(hash, &p->sway_y, sizeof p->sway_y);
    return zbs_fnv_bytes(hash, &p->sway_z, sizeof p->sway_z);
}

static float clamp_unit(float y)
{
    if (y > 1.f)
        return 1.f;
    if (y < -1.f)
        return -1.f;
    return y;
}

static double slope01(double radians)
{
    double s = radians / 1.5707963267948966;
    if (s < 0)
        return 0;
    if (s > 1)
        return 1;
    return s;
}

static uint16_t biome_pick(const struct zbs_world *w, const struct zbio_sample *sample,
                           const struct zbio_climate *climate, const struct zbio_surface *soil,
                           const ztr_surface *surface)
{
    uint16_t biome = (uint16_t)sample->primary;
    double deg = surface->slope * (180.0 / 3.141592653589793);
    int high = surface->height >= (double)w->alpine_height_m;
    int steep = deg >= (double)w->steep_deg;
    if (biome >= 32u)
        biome = 0;
    if (climate->river_factor > w->biome.river_threshold &&
        surface->height < (double)w->sea_level + 2.0)
        biome = ZBIO_RIVER;
    if ((high || steep) && soil->vegetation < (double)w->fertility_min)
        biome = ZBIO_ALPINE;
    return biome;
}

static int sample_cell(struct zbs_stream *s, int32_t tx, int32_t tz, uint32_t ix,
                       uint32_t iz)
{
    double x = (double)tx * s->world.tile_m + ((double)ix + 0.5) * s->world.spacing_m;
    double z = (double)tz * s->world.tile_m + ((double)iz + 0.5) * s->world.spacing_m;
    ztr_surface surface;
    struct zbio_climate climate;
    struct zbio_sample sample;
    struct zbio_surface soil;
    uint32_t at;
    if (!ztr_sample(s->world.terrain, x, z, &surface))
        return ZBS_ERR_STATE;
    if (!zbio_eval_climate(&s->world.biome, x, z, &climate))
        return ZBS_ERR_STATE;
    if (!zbio_classify(&climate, s->world.biome.sea_level, s->world.biome.river_threshold,
                       &sample))
        return ZBS_ERR_STATE;
    if (!zbio_surface_eval(climate.elevation, climate.temperature, climate.moisture,
                           slope01(surface.slope), &soil))
        return ZBS_ERR_STATE;
    at = iz * s->world.cells + ix;
    s->buf.height[at] = (float)surface.height;
    s->buf.normal_y[at] = clamp_unit((float)surface.normal.y);
    s->buf.moisture[at] = climate.moisture;
    s->buf.biome[at] = biome_pick(&s->world, &sample, &climate, &soil, &surface);
    return ZBS_OK;
}

static int fill_fields(struct zbs_stream *s, int32_t tx, int32_t tz)
{
    uint32_t iz, ix, n = s->world.cells;
    for (iz = 0; iz < n; iz++) {
        for (ix = 0; ix < n; ix++) {
            int st = sample_cell(s, tx, tz, ix, iz);
            if (st)
                return st;
        }
    }
    return ZBS_OK;
}

static int map_zvg(int st)
{
    if (st == ZVG_OK)
        return ZBS_OK;
    if (st == ZVG_ERR_NULL)
        return ZBS_ERR_NULL;
    if (st == ZVG_ERR_RANGE)
        return ZBS_ERR_RANGE;
    if (st == ZVG_ERR_CAPACITY)
        return ZBS_ERR_CAPACITY;
    if (st == ZVG_ERR_ALIAS)
        return ZBS_ERR_ALIAS;
    if (st == ZVG_ERR_NAN)
        return ZBS_ERR_NAN;
    return ZBS_ERR_STATE;
}

static int scatter_tile(struct zbs_stream *s, int32_t tx, int32_t tz, uint32_t cap,
                        struct zvg_report *report)
{
    struct zvg_request req;
    memset(&req, 0, sizeof req);
    req.seed = tile_seed(s->world.world_seed, tx, tz);
    req.species = s->world.species;
    req.species_count = s->world.species_count;
    req.tile.width = s->world.cells;
    req.tile.depth = s->world.cells;
    req.tile.origin_x = (float)((double)tx * s->world.tile_m);
    req.tile.origin_z = (float)((double)tz * s->world.tile_m);
    req.tile.spacing = s->world.spacing_m;
    req.tile.sea_level = s->world.sea_level;
    req.tile.height = s->buf.height;
    req.tile.normal_y = s->buf.normal_y;
    req.tile.moisture = s->buf.moisture;
    req.tile.biome = s->buf.biome;
    req.grid.head = s->buf.grid_head;
    req.grid.next = s->buf.grid_next;
    req.grid.stride = s->buf.grid_stride;
    req.grid.rows = s->buf.grid_rows;
    req.grid.slot_cap = s->buf.grid_slots;
    return map_zvg(zvg_scatter(&req, s->buf.scatter, cap, report));
}

static int emits(uint32_t detail, uint8_t kind)
{
    if (kind == ZVG_KIND_GRASS)
        return detail == ZBS_DETAIL_FULL;
    if (kind == ZVG_KIND_SHRUB)
        return detail == ZBS_DETAIL_FULL || detail == ZBS_DETAIL_MID ||
               detail == ZBS_DETAIL_LOW;
    if (kind == ZVG_KIND_TREE)
        return detail != ZBS_DETAIL_EVICTED;
    return 0;
}

static uint8_t lod_of(uint32_t detail, uint8_t kind)
{
    if (!emits(detail, kind))
        return ZBS_LOD_HIDDEN;
    if (detail == ZBS_DETAIL_FULL)
        return ZBS_LOD_HERO;
    if (detail == ZBS_DETAIL_MID)
        return ZBS_LOD_MID;
    if (detail == ZBS_DETAIL_LOW)
        return ZBS_LOD_LOW;
    return ZBS_LOD_IMPOSTOR;
}

static void note(struct zbs_tile *tile, const struct zbs_instance *p)
{
    if (p->kind == ZVG_KIND_TREE)
        tile->tree_count++;
    else if (p->kind == ZVG_KIND_SHRUB)
        tile->shrub_count++;
    else if (p->kind == ZVG_KIND_GRASS)
        tile->grass_count++;
    if (p->lod == ZBS_LOD_IMPOSTOR)
        tile->impostor_count++;
    if (p->kind == ZVG_KIND_GRASS && p->lod == ZBS_LOD_HERO)
        tile->hero_grass_count++;
}

static void store_one(struct zbs_stream *s, const struct zvg_instance *src, uint32_t index,
                      int32_t tx, int32_t tz, uint32_t detail, struct zbs_instance *dst)
{
    dst->uid = make_uid(s->world.world_seed, tx, tz, index);
    dst->x = src->x;
    dst->y = src->y;
    dst->z = src->z;
    dst->yaw = src->yaw;
    dst->scale = src->scale;
    dst->tilt = src->tilt;
    dst->stiffness = src->stiffness;
    dst->gust_phase = src->gust_phase;
    dst->sway_x = 0.f;
    dst->sway_y = 0.f;
    dst->sway_z = 0.f;
    dst->species = src->species;
    dst->kind = src->kind;
    dst->lod = lod_of(detail, src->kind);
}

static void store_all(struct zbs_stream *s, uint32_t count, int32_t tx, int32_t tz,
                      uint32_t detail, struct zbs_instance *dst, struct zbs_tile *tile)
{
    uint32_t i;
    tile->content = zbs_fnv_basis;
    for (i = 0; i < count; i++) {
        store_one(s, &s->buf.scatter[i], i, tx, tz, detail, &dst[i]);
        note(tile, &dst[i]);
        tile->content = hash_instance(tile->content, &dst[i]);
    }
    tile->count = count;
}

int zbs_fill_tile(struct zbs_stream *stream, int32_t tx, int32_t tz, uint32_t detail,
                  struct zbs_instance *dst, uint32_t cap, struct zbs_tile *tile)
{
    struct zvg_report report;
    uint32_t limit;
    int st;
    memset(tile, 0, sizeof *tile);
    if (!dst || !cap)
        return ZBS_ERR_CAPACITY;
    st = fill_fields(stream, tx, tz);
    if (st)
        return st;
    limit = cap < stream->buf.scatter_cap ? cap : stream->buf.scatter_cap;
    st = scatter_tile(stream, tx, tz, limit, &report);
    if (st)
        return st;
    store_all(stream, report.count, tx, tz, detail, dst, tile);
    return ZBS_OK;
}
