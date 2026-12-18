/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include <zterrainclip/zterrainclip.h>

#undef NDEBUG
#include <assert.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

static uint64_t digest = UINT64_C(14695981039346656037);

static void hash_u64(uint64_t value)
{
    for (unsigned i = 0; i < 8; ++i) {
        digest ^= value & UINT64_C(255);
        digest *= UINT64_C(1099511628211);
        value >>= 8;
    }
}

static void hash_height(double value)
{
    hash_u64((uint64_t)llround(value * 1024));
}

enum { GRID = 31, LEVELS = 11, STEPS = 240, SIDE = GRID - 1,
       CAP = GRID * GRID * LEVELS, INDICES = 6 * SIDE * SIDE };
static const struct zterrainclip_config config = {GRID, LEVELS, 1};
static struct zterrainclip clip, fresh;
static struct zterrainclip_sample resident[CAP], rebuilt[CAP], scratch[CAP];
static struct zterrainclip_block blocks[ZTERRAINCLIP_MAX_BLOCKS];
static struct zterrainclip_vertex vertices[GRID * GRID];
static uint32_t indices[INDICES];
static size_t callback_until_nan;

static double height(double x, double z, void *context)
{
    size_t *remaining = context;
    if (remaining && *remaining && --*remaining == 0) return NAN;
    double u = x / 4096, v = z / 4096;
    double ripple = fmod(x + 2 * z, 17) / 32;
    return 12 + 3 * u * u + 2 * v * v + u * v + ripple * ripple;
}

static void unit(struct zcontract_vec3d normal)
{
    assert(normal.y > 0);
    assert(fabs(normal.x * normal.x + normal.y * normal.y +
                normal.z * normal.z - 1) <= 1e-6);
}

static struct zterrainclip_surface sample(unsigned level, unsigned x, unsigned z)
{
    struct zterrainclip_surface out;
    assert(zterrainclip_grid_sample(&clip, level, x, z, &out) == ZCONTRACT_OK);
    assert(out.level == level);
    unit(out.normal);
    return out;
}

static void flight(void)
{
    size_t capacity = 0;
    assert(zterrainclip_storage(config, &capacity) == ZCONTRACT_OK && capacity == CAP);
    struct zterrainclip_updates updates;
    struct zcontract_vec3d camera = {-7500, 0, -7500};
    assert(zterrainclip_init(&clip, config, camera, height, &callback_until_nan, resident, CAP,
                             scratch, CAP, &updates) == ZCONTRACT_OK);
    assert(updates.samples_updated == CAP && updates.full_rebuilds == LEVELS);
    size_t touched = 0, shifts = 0;
    for (unsigned step = 0; step <= STEPS; ++step) {
        camera.x = camera.z = -7500 + 15000.0 * step / STEPS;
        assert(zterrainclip_update(&clip, camera, scratch, CAP, &updates) == ZCONTRACT_OK);
        if (!step) assert(!updates.samples_updated && !updates.full_rebuilds && !updates.ring_shifts);
        assert(updates.samples_updated < CAP);
        touched += updates.samples_updated;
        shifts += updates.ring_shifts;
        struct zterrainclip_surface ground;
        assert(zterrainclip_sample_height(&clip, camera.x, camera.z, &ground) == ZCONTRACT_OK);
        assert(ground.level == 0 && isfinite(ground.height));
        unit(ground.normal);
        if (!(step % 2)) assert(fabs(ground.height - height(camera.x, camera.z, NULL)) <= 1e-6);
        hash_u64(updates.samples_updated);
        hash_u64(updates.full_rebuilds);
        hash_u64(updates.ring_shifts);
        hash_height(ground.height);
    }
    assert(touched > 0 && touched < (size_t)STEPS * CAP);
    assert(shifts > 0);
    assert(zterrainclip_init(&fresh, config, camera, height, NULL, rebuilt, CAP,
                             scratch, CAP, &updates) == ZCONTRACT_OK);
    assert(memcmp(resident, rebuilt, sizeof resident) == 0);
    for (size_t i = 0; i < CAP; ++i) hash_height(resident[i].height);
    printf("flight: %d steps, %zu sample updates of %zu, %zu ring shifts\n",
           STEPS, touched, (size_t)STEPS * CAP, shifts);
}

static void strip(void)
{
    struct zcontract_vec3d camera = {0, 0, 0};
    struct zterrainclip_updates updates;
    assert(zterrainclip_init(&fresh, config, camera, height, NULL, rebuilt, CAP,
                             scratch, CAP, &updates) == ZCONTRACT_OK);
    camera.x = 2;
    assert(zterrainclip_update(&fresh, camera, scratch, CAP, &updates) == ZCONTRACT_OK);
    assert(updates.samples_updated == 2 * GRID);
    assert(updates.ring_shifts == 1 && updates.full_rebuilds == 0);
    hash_u64(updates.samples_updated);
}

static unsigned along(unsigned edge, unsigned coordinate)
{
    return edge % 2 ? SIDE - coordinate : coordinate;
}

static struct zterrainclip_surface edge_sample(unsigned level, unsigned edge,
                                               unsigned inward, unsigned offset)
{
    return edge < 2 ? sample(level, along(edge, inward), offset)
                    : sample(level, offset, along(edge, inward));
}

static void seams(void)
{
    for (unsigned level = 0; level + 1 < LEVELS; ++level) {
        const struct zterrainclip_level *fine = &clip.levels[level];
        const struct zterrainclip_level *coarse = &clip.levels[level + 1];
        for (unsigned edge = 0; edge < 4; ++edge) {
            double alpha = -1;
            for (unsigned offset = SIDE / 2 + 1; offset > 0; --offset) {
                struct zterrainclip_surface vertex = edge_sample(level, edge, offset - 1,
                                                                  SIDE / 2);
                assert(vertex.alpha >= alpha && vertex.alpha >= 0 && vertex.alpha <= 1);
                alpha = vertex.alpha;
                hash_height(alpha);
            }
            assert(alpha == 1);
            for (unsigned k = 0; k <= SIDE; ++k) {
                unsigned x = edge < 2 ? along(edge, 0) : k;
                unsigned z = edge < 2 ? k : along(edge, 0);
                int64_t dx = fine->origin_x + x - 2 * coarse->origin_x;
                int64_t dz = fine->origin_z + z - 2 * coarse->origin_z;
                assert(dx >= 0 && dx <= 2 * SIDE && dz >= 0 && dz <= 2 * SIDE);
                unsigned cx = (unsigned)dx / 2, cz = (unsigned)dz / 2;
                struct zterrainclip_surface vertex = sample(level, x, z);
                double target = sample(level + 1, cx, cz).height;
                if ((dx % 2) || (dz % 2))
                    target = (target + sample(level + 1, cx + (unsigned)(dx % 2),
                                              cz + (unsigned)(dz % 2)).height) / 2;
                assert(fabs(vertex.height - target) <= 1e-6);
                hash_height(vertex.height);
            }
        }
    }
}

static void check_triangle(struct zterrainclip_block block, unsigned width,
                           size_t tri, double *area)
{
    double x = 0, y = 0, z = 0;
    const struct zterrainclip_level *level = &clip.levels[block.level];
    for (unsigned k = 0; k < 3; ++k) {
        unsigned index = indices[tri + k];
        unsigned ix = block.x0 + index % width, iz = block.z0 + index / width;
        assert(ix <= block.x1 && iz <= block.z1);
        const struct zcontract_vec3f point = vertices[index].position;
        if (block.level + 1 < LEVELS) {
            ix = (unsigned)llround((point.x + clip.camera.x) / level->spacing -
                                   (double)level->origin_x);
            iz = (unsigned)llround((point.z + clip.camera.z) / level->spacing -
                                   (double)level->origin_z);
            if (ix == 0 || ix == SIDE) assert(iz % 2 == 0);
            if (iz == 0 || iz == SIDE) assert(ix % 2 == 0);
        }
        x += point.x;
        y += point.y;
        z += point.z;
        hash_u64(index);
    }
    const struct zcontract_vec3f a = vertices[indices[tri]].position;
    const struct zcontract_vec3f b = vertices[indices[tri + 1]].position;
    const struct zcontract_vec3f c = vertices[indices[tri + 2]].position;
    const double cross_y = ((double)b.z - a.z) * ((double)c.x - a.x) -
                           ((double)b.x - a.x) * ((double)c.z - a.z);
    assert(cross_y > 0);
    *area += cross_y / 2;
    struct zterrainclip_surface ground;
    assert(zterrainclip_sample_height(&clip, clip.camera.x + x / 3,
                                       clip.camera.z + z / 3, &ground) == ZCONTRACT_OK);
    assert(ground.level == block.level && fabs(ground.height - y / 3) < 1e-4);
    hash_height(ground.height);
}

static void check_vertex(struct zterrainclip_block block, unsigned x, unsigned z,
                         struct zterrainclip_vertex vertex)
{
    const struct zterrainclip_level *level = &clip.levels[block.level];
    if (block.level + 1 < LEVELS) {
        if (x == 0 || x == SIDE) z -= z % 2;
        if (z == 0 || z == SIDE) x -= x % 2;
    }
    struct zterrainclip_surface world = sample(block.level, x, z);
    double wx = ((double)level->origin_x + x) * level->spacing;
    double wz = ((double)level->origin_z + z) * level->spacing;
    assert(fabs(vertex.position.x - (wx - clip.camera.x)) < 1e-4);
    assert(fabs(vertex.position.y - world.height) < 1e-4);
    assert(fabs(vertex.position.z - (wz - clip.camera.z)) < 1e-4);
    assert(fabs(vertex.alpha - world.alpha) < 1e-6);
    unit((struct zcontract_vec3d){vertex.normal.x, vertex.normal.y, vertex.normal.z});
}

static void mesh(void)
{
    struct zcontract_vec3d camera = {7900.125, 42, -7850.375};
    struct zterrainclip_updates updates;
    assert(zterrainclip_update(&clip, camera, scratch, CAP, &updates) == ZCONTRACT_OK);
    struct zterrainclip_visibility all, culled;
    struct zterrainclip_frustum frustum = {.planes = {{1, 0, 0, 0}}, .count = 1};
    assert(zterrainclip_blocks(&clip, NULL, blocks, ZTERRAINCLIP_MAX_BLOCKS,
                               &all) == ZCONTRACT_OK);
    assert(all.visible_blocks == all.total_blocks && all.visible_blocks > 1);
    double total_area = 0;
    for (size_t i = 0; i < all.visible_blocks; ++i) {
        struct zterrainclip_block block = blocks[i];
        unsigned width = block.x1 - block.x0 + 1;
        unsigned depth = block.z1 - block.z0 + 1;
        size_t count = 0;
        assert(zterrainclip_extract(&clip, block, vertices, GRID * GRID, indices, INDICES,
                                    &count) == ZCONTRACT_OK);
        assert(count && count % 3 == 0 && count <= 6 * (width - 1) * (depth - 1));
        for (unsigned z = 0; z < depth; ++z)
            for (unsigned x = 0; x < width; ++x)
                check_vertex(block, block.x0 + x, block.z0 + z, vertices[z * width + x]);
        double area = 0;
        for (size_t j = 0; j < count; j += 3) check_triangle(block, width, j, &area);
        assert(area > 0);
        total_area += area;
        hash_u64(count);
    }
    double extent = SIDE * clip.levels[LEVELS - 1].spacing;
    assert(total_area == extent * extent);
    assert(zterrainclip_blocks(&clip, &frustum, blocks, ZTERRAINCLIP_MAX_BLOCKS,
                               &culled) == ZCONTRACT_OK);
    assert(culled.total_blocks == all.total_blocks);
    assert(culled.visible_blocks > 0 && culled.visible_blocks < all.visible_blocks);
    for (size_t i = 0; i < culled.visible_blocks; ++i) {
        const struct zterrainclip_block block = blocks[i];
        const struct zterrainclip_level *level = &clip.levels[block.level];
        assert(((double)level->origin_x + block.x1) * level->spacing >= camera.x);
    }
    hash_u64(all.total_blocks);
    hash_u64(culled.visible_blocks);
    printf("mesh: %zu of %zu blocks after culling\n", culled.visible_blocks, all.total_blocks);
}

static unsigned char approved_state[sizeof clip], approved_resident[sizeof resident];

static void check_invalid(enum zcontract_err err, struct zterrainclip_updates updates,
                          bool fail_callback)
{
    assert(err != ZCONTRACT_OK);
    assert(memcmp(approved_state, &clip, sizeof approved_state) == 0);
    assert(memcmp(approved_resident, resident, sizeof approved_resident) == 0);
    assert(updates.samples_updated == 17 && updates.full_rebuilds == 19 &&
           updates.ring_shifts == 23);
    if (fail_callback) assert(callback_until_nan == 0);
    hash_u64((uint64_t)err);
}

static void invalid_config(void)
{
    static const struct zterrainclip_config cases[] = {
        {GRID - 1, LEVELS, 1},
        {GRID - 2, LEVELS, 1},
        {GRID, ZTERRAINCLIP_MAX_LEVELS + 1, 1},
        {GRID, 0, 1},
        {GRID, LEVELS, 0},
        {GRID, LEVELS, NAN},
    };
    for (size_t i = 0; i < sizeof cases / sizeof *cases; ++i) {
        struct zterrainclip_updates updates = {17, 19, 23};
        enum zcontract_err err = zterrainclip_init(&clip, cases[i], clip.camera, height, NULL,
                                                   resident, CAP, scratch, CAP, &updates);
        check_invalid(err, updates, false);
    }
}

static void invalid_calls(void)
{
    static const struct {
        struct zcontract_vec3d camera;
        size_t resident_count, scratch_count;
        zterrainclip_height_fn callback;
        bool test_update, fail_callback;
    } cases[] = {
        {{-8050, NAN, 8050}, CAP, CAP, height, true, false},
        {{-8050, 42, 1e100}, CAP, CAP, height, true, false},
        {{-8050, 42, 8050}, CAP - 1, CAP, height, false, false},
        {{-8050, 42, 8050}, CAP, CAP - 1, height, true, false},
        {{-8050, 42, 8050}, CAP, CAP, NULL, false, false},
        {{-8050, 42, 8050}, CAP, CAP, height, true, true},
    };
    for (size_t i = 0; i < sizeof cases / sizeof *cases; ++i) {
        struct zterrainclip_updates updates = {17, 19, 23};
        callback_until_nan = cases[i].fail_callback ? 113 : 0;
        enum zcontract_err err = zterrainclip_init(&clip, config, cases[i].camera,
                                                   cases[i].callback, &callback_until_nan,
                                                   resident, cases[i].resident_count, scratch,
                                                   cases[i].scratch_count, &updates);
        check_invalid(err, updates, cases[i].fail_callback);
        if (cases[i].test_update) {
            callback_until_nan = cases[i].fail_callback ? 113 : 0;
            err = zterrainclip_update(&clip, cases[i].camera, scratch,
                                       cases[i].scratch_count, &updates);
            check_invalid(err, updates, cases[i].fail_callback);
        }
    }
}

static void invalid(void)
{
    memcpy(approved_state, &clip, sizeof approved_state);
    memcpy(approved_resident, resident, sizeof approved_resident);
    invalid_config();
    invalid_calls();
}

#include "mesh_checks.h"

int main(void)
{
    flight();
    strip();
    seams();
    mesh();
    culling_conservatism();
    query_errors();
    minimum_grid();
    invalid();
    printf("acceptance fnv1a64=%016" PRIx64 "\n", digest);
    fflush(stdout);
    assert(digest == UINT64_C(0x0352917e7af71032));
    return 0;
}
