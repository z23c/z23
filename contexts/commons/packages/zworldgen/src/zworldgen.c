/* Copyright 2026 Rhett Creighton - Apache License 2.0 */
#include "zworldgen/zworldgen.h"

#include <stdio.h>
#include <string.h>

static uint32_t zterrain_mix(uint32_t x)
{
    x ^= x >> 16;
    x *= 0x7FEB352Du;
    x ^= x >> 15;
    x *= 0x846CA68Bu;
    x ^= x >> 16;
    return x;
}

static uint32_t zterrain_hash(uint32_t seed, int64_t x, int64_t y, int octave)
{
    uint32_t h = seed ^ (0xA5A5A5A5u + (uint32_t)octave * 0x9E3779B9u);
    uint64_t ux = (uint64_t)x;
    uint64_t uy = (uint64_t)y;
    h ^= (uint32_t)ux * 0x9E3779B1u;
    h ^= (uint32_t)(ux >> 32) * 0xC2B2AE35u;
    h ^= (uint32_t)uy * 0x85EBCA77u;
    h ^= (uint32_t)(uy >> 32) * 0x27D4EB2Fu;
    return zterrain_mix(h);
}

static void zterrain_split(int64_t w, int cell, int64_t *iq, int32_t *frac)
{
    int64_t q = w / cell;
    int64_t r = w % cell;
    if (r < 0) {
        q -= 1;
        r += cell;
    }
    *iq = q;
    *frac = (int32_t)r;
}

static int32_t zterrain_dot(uint32_t h, int32_t dx, int32_t dy)
{
    int32_t gx = (h & 1u) ? 1 : -1;
    int32_t gy = (h & 2u) ? 1 : -1;
    return gx * dx + gy * dy;
}

static int32_t zterrain_fade(int32_t frac, int cell)
{
    int32_t t = (int32_t)(((int64_t)frac << 15) / cell);
    int64_t u0 = t;
    int64_t t2 = (u0 * u0) >> 15;
    int64_t t3 = (t2 * u0) >> 15;
    int64_t t4 = (t3 * u0) >> 15;
    int64_t t5 = (t4 * u0) >> 15;
    int64_t u = t5 * 6 - t4 * 15 + t3 * 10;
    if (u < 0) return 0;
    if (u > 32768) return 32768;
    return (int32_t)u;
}

static int32_t zterrain_lerp(int32_t a, int32_t b, int32_t t)
{
    /* Floor division: signed >> is implementation-defined. */
    int64_t v = (int64_t)(b - a) * (int64_t)t;
    int64_t d = 32768;
    int64_t q = v / d;
    if (v < 0 && v % d != 0) q--;
    return a + (int32_t)q;
}

static int32_t zterrain_noise(uint32_t seed, int64_t wx, int64_t wy, int cell, int octave)
{
    int64_t ix, iy;
    int32_t fx, fy;
    zterrain_split(wx, cell, &ix, &fx);
    zterrain_split(wy, cell, &iy, &fy);
    int32_t d00 = zterrain_dot(zterrain_hash(seed, ix, iy, octave), fx, fy);
    int32_t d10 = zterrain_dot(zterrain_hash(seed, ix + 1, iy, octave), fx - cell, fy);
    int32_t d01 = zterrain_dot(zterrain_hash(seed, ix, iy + 1, octave), fx, fy - cell);
    int32_t d11 = zterrain_dot(zterrain_hash(seed, ix + 1, iy + 1, octave), fx - cell, fy - cell);
    int32_t tx = zterrain_fade(fx, cell);
    int32_t ty = zterrain_fade(fy, cell);
    return zterrain_lerp(zterrain_lerp(d00, d10, tx), zterrain_lerp(d01, d11, tx), ty);
}

static int zterrain_cell(int octave)
{
    int cell = 64 >> octave;
    if (cell < 2) cell = 2;
    return cell;
}

static int32_t zterrain_fbm(uint32_t seed, int64_t wx, int64_t wy, int octaves)
{
    int32_t acc = 0;
    int32_t amp = 80;
    for (int o = 0; o < octaves; o++) {
        acc += zterrain_noise(seed, wx, wy, zterrain_cell(o), o) * amp;
        amp >>= 1;
    }
    return acc;
}

static int16_t zterrain_clamp16(int32_t v)
{
    if (v > 32767) return 32767;
    if (v < -32768) return (int16_t)-32768;
    return (int16_t)v;
}

bool zterrain_generate_chunk(uint32_t seed, int32_t chunk_x, int32_t chunk_y,
                             int32_t size, int32_t octaves, int16_t *out_heights)
{
    if (!out_heights) return false;
    if (size < ZTERRAIN_SIZE_MIN || size > ZTERRAIN_SIZE_MAX) return false;
    if (octaves < ZTERRAIN_OCTAVES_MIN || octaves > ZTERRAIN_OCTAVES_MAX) return false;
    for (int32_t iy = 0; iy < size; iy++) {
        int64_t wy = (int64_t)chunk_y * (int64_t)(size - 1) + iy;
        for (int32_t ix = 0; ix < size; ix++) {
            int64_t wx = (int64_t)chunk_x * (int64_t)(size - 1) + ix;
            int32_t h = zterrain_fbm(seed, wx, wy, octaves);
            out_heights[iy * size + ix] = zterrain_clamp16(h);
        }
    }
    return true;
}

enum zterrain_biome zterrain_biome_at(int16_t height)
{
    if (height < -6000) return ZTERRAIN_WATER;
    if (height < -2000) return ZTERRAIN_BEACH;
    if (height < 2000) return ZTERRAIN_GRASS;
    if (height < 7000) return ZTERRAIN_FOREST;
    if (height < 12000) return ZTERRAIN_ROCK;
    return ZTERRAIN_SNOW;
}

static void zterrain_tally(const int16_t *h, int32_t n, int16_t *mn, int16_t *mx, uint32_t *c)
{
    *mn = h[0];
    *mx = h[0];
    for (int i = 0; i < 6; i++) c[i] = 0;
    for (int32_t i = 0; i < n; i++) {
        if (h[i] < *mn) *mn = h[i];
        if (h[i] > *mx) *mx = h[i];
        c[zterrain_biome_at(h[i])]++;
    }
}

size_t zterrain_chunk_summary(uint32_t seed, int32_t chunk_x, int32_t chunk_y,
                              int32_t size, int32_t octaves,
                              const int16_t *heights, char *buf, size_t cap)
{
    if (!heights || !buf || cap < 48) return 0;
    if (size < ZTERRAIN_SIZE_MIN || size > ZTERRAIN_SIZE_MAX) return 0;
    if (octaves < ZTERRAIN_OCTAVES_MIN || octaves > ZTERRAIN_OCTAVES_MAX) return 0;
    int16_t mn, mx;
    uint32_t c[6];
    zterrain_tally(heights, size * size, &mn, &mx, c);
    char tmp[256];
    int wrote = snprintf(tmp, sizeof tmp,
                         "{\"seed\":%u,\"chunk\":[%d,%d],\"size\":%d,\"octaves\":%d,"
                         "\"min\":%d,\"max\":%d,\"biomes\":{\"WATER\":%u,\"BEACH\":%u,"
                         "\"GRASS\":%u,\"FOREST\":%u,\"ROCK\":%u,\"SNOW\":%u}}",
                         seed, chunk_x, chunk_y, size, octaves, (int)mn, (int)mx,
                         c[0], c[1], c[2], c[3], c[4], c[5]);
    if (wrote < 0 || (size_t)wrote >= sizeof tmp || (size_t)wrote >= cap) return 0;
    memcpy(buf, tmp, (size_t)wrote + 1u);
    return (size_t)wrote;
}

static bool zworld_finite(float v)
{
    return v == v && v < 1.0e20f && v > -1.0e20f;
}

static bool zworld_fold(int32_t sector, float local, int32_t *out_s, float *out_l)
{
    if (!zworld_finite(local)) return false;
    double rem = (double)local;
    int64_t ns = (int64_t)sector;
    if (rem < 0.0 || rem >= 1024.0) {
        /* ±2^33 covers every int32 sector step. The bound is inside the
         * exact int64 range, so the cast of floor(q) is defined. */
        const double qlim = (double)(UINT64_C(1) << 33);
        double q = rem / 1024.0;
        if (!(q < qlim && q > -qlim)) return false;
        int64_t delta = (int64_t)q;
        if (q < 0.0 && (double)delta != q) delta--;
        int64_t new_sector = ns + delta;
        ns = new_sector;
        rem = rem - (double)delta * 1024.0;
        if (rem < 0.0) {
            rem += 1024.0;
            ns--;
        } else if (rem >= 1024.0) {
            rem -= 1024.0;
            ns++;
        }
    }
    /* 1024 - 0x1p-16 is in range as a double and rounds to 1024.0f. */
    float fl = (float)rem;
    if (fl >= 1024.0f) {
        fl = 0.0f;
        ns++;
    }
    if (ns > (int64_t)INT32_MAX || ns < (int64_t)INT32_MIN) return false;
    *out_s = (int32_t)ns;
    *out_l = fl;
    return true;
}

bool zworld_pos_normalize(struct zworld_pos *p)
{
    if (!p) return false;
    struct zworld_pos tmp;
    if (!zworld_fold(p->sector_x, p->local_x, &tmp.sector_x, &tmp.local_x)) return false;
    if (!zworld_fold(p->sector_y, p->local_y, &tmp.sector_y, &tmp.local_y)) return false;
    if (!zworld_fold(p->sector_z, p->local_z, &tmp.sector_z, &tmp.local_z)) return false;
    *p = tmp;
    return true;
}

static bool zworld_delta_axis(int32_t sa, float la, int32_t sb, float lb, float *out)
{
    int64_t ds = (int64_t)sa - (int64_t)sb;
    double d = (double)ds * 1024.0 + (double)la - (double)lb;
    float f = (float)d;
    if (!zworld_finite(f)) return false;
    *out = f;
    return true;
}

bool zworld_pos_delta(const struct zworld_pos *a, const struct zworld_pos *b,
                      float *out_dx, float *out_dy, float *out_dz)
{
    if (!a || !b || !out_dx || !out_dy || !out_dz) return false;
    struct zworld_pos aa = *a;
    struct zworld_pos bb = *b;
    if (!zworld_pos_normalize(&aa) || !zworld_pos_normalize(&bb)) return false;
    if (!zworld_delta_axis(aa.sector_x, aa.local_x, bb.sector_x, bb.local_x, out_dx)) return false;
    if (!zworld_delta_axis(aa.sector_y, aa.local_y, bb.sector_y, bb.local_y, out_dy)) return false;
    if (!zworld_delta_axis(aa.sector_z, aa.local_z, bb.sector_z, bb.local_z, out_dz)) return false;
    return true;
}

static uint32_t zpg_next(uint32_t *s)
{
    uint32_t x = *s;
    x ^= x << 13;
    x ^= x >> 17;
    x ^= x << 5;
    if (x == 0u) x = 0xA5A5A5A5u;
    *s = x;
    return x;
}

static bool zpg_dims(int32_t width, int32_t height, int32_t *cols, int32_t *rows)
{
    if (width < 16 || height < 16) return false;
    if (width > 4096 || height > 4096) return false;
    int32_t c = width / 10;
    int32_t r = height / 10;
    if (c > 16) c = 16;
    if (r > 16) r = 16;
    *cols = c;
    *rows = r;
    return true;
}

static bool zpg_caps(const struct zprocgen_layout_out *out, int32_t cols, int32_t rows)
{
    if (!out || !out->rooms || !out->roads) return false;
    uint32_t rooms = (uint32_t)cols * (uint32_t)rows;
    uint32_t links = (uint32_t)rows * (uint32_t)(cols - 1) + (uint32_t)cols * (uint32_t)(rows - 1);
    if (out->room_cap < rooms) return false;
    if (out->road_cap < links * 2u) return false;
    return true;
}

static int32_t zpg_span(uint32_t *rng, int32_t cell)
{
    int32_t max_s = cell - 2;
    if (max_s < 3) max_s = 3;
    int32_t span = 3 + (int32_t)(zpg_next(rng) % (uint32_t)(max_s - 2));
    if (span > max_s) span = max_s;
    return span;
}

static int32_t zpg_origin(uint32_t *rng, int32_t cell, int32_t span)
{
    int32_t slack = cell - 2 - span;
    if (slack <= 0) return 1;
    return 1 + (int32_t)(zpg_next(rng) % (uint32_t)slack);
}

static void zpg_room(uint32_t *rng, int32_t cell_x, int32_t cell_w, int32_t cell_y,
                     int32_t cell_h, struct zprocgen_rect *room)
{
    int32_t w = zpg_span(rng, cell_w);
    int32_t h = zpg_span(rng, cell_h);
    room->x = cell_x + zpg_origin(rng, cell_w, w);
    room->y = cell_y + zpg_origin(rng, cell_h, h);
    room->w = w;
    room->h = h;
}

static void zpg_link(const struct zprocgen_rect *a, const struct zprocgen_rect *b,
                     struct zprocgen_rect *hseg, struct zprocgen_rect *vseg)
{
    int32_t ax = a->x + a->w / 2;
    int32_t ay = a->y + a->h / 2;
    int32_t bx = b->x + b->w / 2;
    int32_t by = b->y + b->h / 2;
    int32_t x0 = ax;
    int32_t x1 = bx;
    if (x1 < x0) {
        int32_t t = x0;
        x0 = x1;
        x1 = t;
    }
    hseg->x = x0;
    hseg->y = ay;
    hseg->w = x1 - x0 + 1;
    hseg->h = 1;
    int32_t y0 = ay;
    int32_t y1 = by;
    if (y1 < y0) {
        int32_t t = y0;
        y0 = y1;
        y1 = t;
    }
    vseg->x = bx;
    vseg->y = y0;
    vseg->w = 1;
    vseg->h = y1 - y0 + 1;
}

static void zpg_fill(uint32_t seed, int32_t width, int32_t height, int32_t cols, int32_t rows,
                     struct zprocgen_layout_out *out)
{
    int32_t cw = width / cols;
    int32_t ch = height / rows;
    uint32_t rng = seed | 1u;
    uint32_t n = 0;
    for (int32_t y = 0; y < rows; y++) {
        for (int32_t x = 0; x < cols; x++) {
            zpg_room(&rng, x * cw, cw, y * ch, ch, &out->rooms[n]);
            n++;
        }
    }
    out->room_count = n;
    uint32_t roads = 0;
    for (int32_t y = 0; y < rows; y++) {
        for (int32_t x = 0; x < cols; x++) {
            uint32_t i = (uint32_t)(y * cols + x);
            if (x + 1 < cols) {
                zpg_link(&out->rooms[i], &out->rooms[i + 1],
                         &out->roads[roads], &out->roads[roads + 1]);
                roads += 2;
            }
            if (y + 1 < rows) {
                zpg_link(&out->rooms[i], &out->rooms[i + (uint32_t)cols],
                         &out->roads[roads], &out->roads[roads + 1]);
                roads += 2;
            }
        }
    }
    out->road_count = roads;
}

bool zprocgen_layout_generate(uint32_t seed, int32_t width, int32_t height,
                              struct zprocgen_layout_out *out)
{
    int32_t cols = 0;
    int32_t rows = 0;
    if (!zpg_dims(width, height, &cols, &rows)) return false;
    if (!zpg_caps(out, cols, rows)) return false;
    zpg_fill(seed, width, height, cols, rows, out);
    return true;
}

static bool zparticle_finite(float v)
{
    return v == v && v < 1.0e30f && v > -1.0e30f;
}

bool zparticle_bind(struct zparticle_soa *pool)
{
    if (!pool) return false;
    if (!pool->pos_x || !pool->pos_y || !pool->pos_z) return false;
    if (!pool->vel_x || !pool->vel_y || !pool->vel_z) return false;
    if (!pool->life_ms || !pool->max_life_ms || !pool->kind || !pool->rgba) return false;
    if (pool->capacity == 0u) return false;
    pool->count = 0;
    return true;
}

static bool zparticle_channels(const struct zparticle_soa *pool)
{
    if (!pool) return false;
    if (!pool->pos_x || !pool->pos_y || !pool->pos_z) return false;
    if (!pool->vel_x || !pool->vel_y || !pool->vel_z) return false;
    if (!pool->life_ms || !pool->max_life_ms || !pool->kind || !pool->rgba) return false;
    if (pool->count > pool->capacity) return false;
    return true;
}

static bool zparticle_spawn_ok(const struct zparticle_soa *pool, float px, float py, float pz,
                               float vx, float vy, float vz, float life, float max_life)
{
    if (!zparticle_channels(pool) || pool->count >= pool->capacity) return false;
    if (!zparticle_finite(px) || !zparticle_finite(py) || !zparticle_finite(pz)) return false;
    if (!zparticle_finite(vx) || !zparticle_finite(vy) || !zparticle_finite(vz)) return false;
    if (!zparticle_finite(life) || !zparticle_finite(max_life)) return false;
    if (life <= 0.f || max_life <= 0.f) return false;
    return true;
}

bool zparticle_spawn(struct zparticle_soa *pool, float px, float py, float pz,
                     float vx, float vy, float vz, float life_ms,
                     float max_life_ms, uint8_t kind, uint32_t rgba)
{
    if (!zparticle_spawn_ok(pool, px, py, pz, vx, vy, vz, life_ms, max_life_ms)) return false;
    uint32_t i = pool->count;
    pool->pos_x[i] = px;
    pool->pos_y[i] = py;
    pool->pos_z[i] = pz;
    pool->vel_x[i] = vx;
    pool->vel_y[i] = vy;
    pool->vel_z[i] = vz;
    pool->life_ms[i] = life_ms;
    pool->max_life_ms[i] = max_life_ms;
    pool->kind[i] = kind;
    pool->rgba[i] = rgba;
    pool->count = i + 1u;
    return true;
}

static void zparticle_swap_pop(struct zparticle_soa *pool, uint32_t i)
{
    uint32_t last = pool->count - 1u;
    pool->pos_x[i] = pool->pos_x[last];
    pool->pos_y[i] = pool->pos_y[last];
    pool->pos_z[i] = pool->pos_z[last];
    pool->vel_x[i] = pool->vel_x[last];
    pool->vel_y[i] = pool->vel_y[last];
    pool->vel_z[i] = pool->vel_z[last];
    pool->life_ms[i] = pool->life_ms[last];
    pool->max_life_ms[i] = pool->max_life_ms[last];
    pool->kind[i] = pool->kind[last];
    pool->rgba[i] = pool->rgba[last];
    pool->count = last;
}

static int zparticle_integrate(struct zparticle_soa *pool, uint32_t i, float dt_ms,
                               float gravity, float drag)
{
    float dt_s = dt_ms * 0.001f;
    float damp = 1.f - drag * dt_s;
    if (damp < 0.f) damp = 0.f;
    float vx = pool->vel_x[i] * damp;
    float vy = (pool->vel_y[i] + gravity * dt_s) * damp;
    float vz = pool->vel_z[i] * damp;
    float px = pool->pos_x[i] + vx * dt_s;
    float py = pool->pos_y[i] + vy * dt_s;
    float pz = pool->pos_z[i] + vz * dt_s;
    float life = pool->life_ms[i] - dt_ms;
    if (!zparticle_finite(px) || !zparticle_finite(py) || !zparticle_finite(pz)) return 0;
    if (!zparticle_finite(vx) || !zparticle_finite(vy) || !zparticle_finite(vz)) return 0;
    if (!zparticle_finite(life) || life <= 0.f) return 0;
    pool->vel_x[i] = vx;
    pool->vel_y[i] = vy;
    pool->vel_z[i] = vz;
    pool->pos_x[i] = px;
    pool->pos_y[i] = py;
    pool->pos_z[i] = pz;
    pool->life_ms[i] = life;
    return 1;
}

static bool zparticle_step_args(const struct zparticle_soa *pool, float dt_ms, float gravity,
                                float drag, const uint32_t *expired)
{
    if (!zparticle_channels(pool) || !expired) return false;
    if (!zparticle_finite(dt_ms) || !zparticle_finite(gravity) || !zparticle_finite(drag)) return false;
    if (dt_ms < 0.f) return false;
    if (pool->count > pool->capacity) return false;
    return true;
}

bool zparticle_step(struct zparticle_soa *pool, float dt_ms, float gravity,
                    float drag, uint32_t *expired)
{
    if (!zparticle_step_args(pool, dt_ms, gravity, drag, expired)) return false;
    *expired = 0;
    uint32_t i = 0;
    while (i < pool->count) {
        if (!zparticle_integrate(pool, i, dt_ms, gravity, drag)) {
            zparticle_swap_pop(pool, i);
            *expired += 1u;
        } else {
            i++;
        }
    }
    return true;
}
