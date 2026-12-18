/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#undef NDEBUG
#include <assert.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

#include "zriverflow/zriverflow.h"

enum { W = 11, H = 11, N = W * H };

struct fixture {
    double heights[N], carved[N];
    zrf_cell cells[N];
    zrf_node nodes[N];
    zrf_reach reaches[N];
    size_t heap[N], order[N];
    zrf_network network;
};

static zrf_storage storage(struct fixture *f)
{
    return (zrf_storage){f->cells, f->nodes, f->reaches, N, N, N, f->heap, f->order, N};
}

static zrf_grid watershed(struct fixture *f)
{
    for (size_t z = 0; z < H; ++z) {
        for (size_t x = 0; x < W; ++x)
            f->heights[z * W + x] = 100.0 + 2.0 * (double)(H - z) + fabs((double)x - 5.0);
    }
    const double branch[] = {37.0, 24.0, 29.0, 25.0};
    for (size_t z = 1; z <= 4; ++z) {
        size_t left = z == 4 ? 4 : 3;
        f->heights[z * W + left] = branch[z - 1];
        f->heights[z * W + W - 1 - left] = z == 2 ? 33.0 : branch[z - 1];
    }
    const double trunk[] = {21.0, 6.0, 5.9, 5.8, 5.7, 5.6};
    for (size_t z = 5; z < H; ++z)
        f->heights[z * W + 5] = trunk[z - 5];
    return (zrf_grid){f->heights, N, W, H, 10.0, 0.001, 5};
}

static void check_routes(const struct fixture *f, size_t count)
{
    size_t outlet_cells = 0;
    for (size_t i = 0; i < count; ++i) {
        size_t j = i, steps = 0;
        while (f->cells[j].downstream != ZRF_NONE) {
            size_t next = f->cells[j].downstream;
            assert(next < count);
            assert(f->cells[j].filled_m >= f->cells[next].filled_m);
            assert(f->cells[j].accumulation < f->cells[next].accumulation);
            assert(f->cells[j].strahler <= f->cells[next].strahler);
            j = next;
            assert(++steps < count);
        }
        if (j == i)
            outlet_cells += f->cells[i].accumulation;
    }
    assert(outlet_cells == count);
}

static void check_confluence(const struct fixture *f)
{
    const size_t i = f->cells[5 * W + 5].node;
    const size_t l = f->cells[4 * W + 4].node, r = f->cells[4 * W + 6].node;
    assert(i != ZRF_NONE && l != ZRF_NONE && r != ZRF_NONE);
    const zrf_node *join = &f->nodes[i], *left = &f->nodes[l], *right = &f->nodes[r];
    assert(join->flags & ZRF_CONFLUENCE);
    assert(left->downstream == i && right->downstream == i && join->incoming == 2);
    assert(left->strahler == right->strahler && join->strahler == left->strahler + 1);
    double inflow = left->discharge_m3_s + right->discharge_m3_s;
    assert(join->discharge_m3_s == inflow + join->local_m3_s);
    assert(join->discharge_m3_s >= inflow);
    bool found = false;
    for (size_t k = 0; k < f->network.reach_count; ++k) {
        if (f->reaches[k].upstream == i) {
            assert(f->reaches[k].discharge_m3_s == join->discharge_m3_s);
            found = true;
        }
    }
    assert(found);
}

static void check_carving(struct fixture *f)
{
    assert(zrf_carve_terrain(&f->network, f->carved, N) == ZCONTRACT_OK);
    for (size_t k = 0; k < f->network.reach_count; ++k) {
        const zrf_reach *r = &f->reaches[k];
        const zrf_node *a = &f->nodes[r->upstream], *b = &f->nodes[r->downstream];
        assert(a->surface_m >= b->surface_m);
        assert(a->bed_m > b->bed_m && f->carved[a->cell] > f->carved[b->cell]);
        assert(r->speed_m_s == r->discharge_m3_s / (r->width_m * r->depth_m));
    }
    for (size_t k = 0; k < f->network.node_count; ++k) {
        const zrf_node *a = &f->nodes[k];
        assert(f->carved[a->cell] == a->bed_m && a->bed_m < f->heights[a->cell]);
    }
    for (size_t i = 0; i < N; ++i)
        assert(f->carved[i] <= f->heights[i]);
    assert(f->carved[3 * W + 1] == f->heights[3 * W + 1]);
}

static void check_samples(const struct fixture *f)
{
    const zrf_network *n = &f->network;
    zrf_flow falls, trunk, dry, side;
    assert(zrf_sample_flow(n, 50.0, 55.0, &falls) == ZCONTRACT_OK);
    assert(zrf_sample_flow(n, 50.0, 85.0, &trunk) == ZCONTRACT_OK);
    assert(zrf_sample_flow(n, 10.0, 30.0, &dry) == ZCONTRACT_OK);
    assert(zrf_sample_flow(n, 50.05, 85.0, &side) == ZCONTRACT_OK);
    assert(falls.in_channel && trunk.in_channel && side.in_channel);
    assert(f->nodes[f->cells[5 * W + 5].node].flags & ZRF_WATERFALL);
    assert(falls.foam_factor > 0.0 && falls.foam_factor > trunk.foam_factor && falls.slope > trunk.slope);
    assert(falls.vz > trunk.vz && trunk.vz > 0.0 && falls.vx == 0.0 && trunk.vx == 0.0);
    assert(!dry.in_channel && dry.water_depth == 0.0);
    assert(side.water_depth < trunk.water_depth && side.bed_y > trunk.bed_y);
    assert(side.water_surface_y == trunk.water_surface_y);
    assert(fabs(falls.water_surface_y - falls.bed_y - falls.water_depth) < 1e-12);
}

static void hash_value(struct zcontract_digest *digest, uint64_t value)
{
    unsigned char little[8];
    for (unsigned i = 0; i < 8; ++i)
        little[i] = (unsigned char)(value >> (i * 8u));
    assert(zcontract_digest_update(digest, little, sizeof little) == ZCONTRACT_OK);
}

static void hash_millionths(struct zcontract_digest *digest, double value)
{
    hash_value(digest, (uint64_t)llround(value * 1e6));
}

static uint64_t digest_watershed(const struct fixture *f)
{
    struct zcontract_digest digest;
    zcontract_digest_init(&digest);
    hash_value(&digest, f->network.node_count);
    hash_value(&digest, f->network.reach_count);
    for (size_t i = 0; i < N; ++i) {
        const zrf_cell *c = &f->cells[i];
        hash_value(&digest, c->downstream == ZRF_NONE ? UINT64_MAX : c->downstream);
        hash_value(&digest, c->accumulation);
        hash_value(&digest, c->strahler);
        hash_millionths(&digest, c->filled_m);
        hash_millionths(&digest, f->carved[i]);
    }
    for (size_t k = 0; k < f->network.node_count; ++k) {
        const zrf_node *a = &f->nodes[k];
        hash_value(&digest, a->cell);
        hash_value(&digest, a->flags);
        hash_millionths(&digest, a->local_m3_s);
        hash_millionths(&digest, a->surface_m);
    }
    for (size_t k = 0; k < f->network.reach_count; ++k) {
        const zrf_reach *r = &f->reaches[k];
        hash_value(&digest, r->upstream);
        hash_value(&digest, r->downstream);
        hash_millionths(&digest, r->discharge_m3_s);
        hash_millionths(&digest, r->width_m);
        hash_millionths(&digest, r->speed_m_s);
        hash_millionths(&digest, r->foam_factor);
    }
    return zcontract_digest_finish(&digest);
}

static void check_flat(void)
{
    struct fixture f = {0};
    zrf_grid g = {f.heights, N, 5, 7, 2.0, 0.0, 1};
    assert(zrf_build(g, storage(&f), &f.network) == ZCONTRACT_OK);
    check_routes(&f, g.width * g.height);
    assert(f.network.node_count == 0 && f.network.reach_count == 0);
    assert(zrf_carve_terrain(&f.network, f.carved, N) == ZCONTRACT_OK);
    assert(memcmp(f.carved, f.heights, g.width * g.height * sizeof(double)) == 0);

    g.rainfall_m_per_s = 0.001;
    assert(zrf_build(g, storage(&f), &f.network) == ZCONTRACT_OK);
    size_t max_area = 0;
    for (size_t i = 0; i < g.width * g.height; ++i)
        if (f.cells[i].accumulation > max_area)
            max_area = f.cells[i].accumulation;
    g.channel_threshold = (int64_t)max_area;
    assert(zrf_build(g, storage(&f), &f.network) == ZCONTRACT_OK);
    assert(f.network.node_count > 0 && f.network.reach_count == 0);
    const zrf_node *pool = &f.nodes[0];
    zrf_flow flow;
    double x = (double)(pool->cell % g.width) * g.cell_size_m;
    double z = (double)(pool->cell / g.width) * g.cell_size_m;
    assert(zrf_sample_flow(&f.network, x, z, &flow) == ZCONTRACT_OK);
    assert(flow.in_channel && flow.water_depth > 0.0 && flow.foam_factor == 0.0 &&
           flow.vx == 0.0 && flow.vz == 0.0);
}

static void check_invalid_grid(void)
{
    struct fixture f;
    memset(&f, 0xa5, sizeof f);
    zrf_grid g = watershed(&f);
    zrf_grid grids[] = {g, g, g, g, g, g, g, g, g, g, g, g};
    grids[0].height_m = nullptr;
    grids[1].width = 2;
    grids[2].height = 2;
    grids[3].cell_size_m = NAN;
    grids[4].cell_size_m = INFINITY;
    grids[5].cell_size_m = 0.0;
    grids[6].rainfall_m_per_s = NAN;
    grids[7].rainfall_m_per_s = INFINITY;
    grids[8].rainfall_m_per_s = -1.0;
    grids[9].channel_threshold = 0;
    grids[10].channel_threshold = -1;
    grids[11].cell_size_m = -1.0;
    struct fixture before;
    memcpy(&before, &f, sizeof f);
    for (size_t i = 0; i < sizeof grids / sizeof grids[0]; ++i) {
        assert(zrf_build(grids[i], storage(&f), &f.network) == ZCONTRACT_INVALID_ARG);
        assert(memcmp(&before, &f, sizeof f) == 0);
    }
    double heights[N];
    memcpy(heights, f.heights, sizeof heights);
    g.height_m = heights;
    const double nonfinite[] = {NAN, INFINITY, -INFINITY};
    for (size_t i = 0; i < sizeof nonfinite / sizeof nonfinite[0]; ++i) {
        heights[N - 1] = nonfinite[i];
        assert(zrf_build(g, storage(&f), &f.network) == ZCONTRACT_INVALID_ARG);
        assert(memcmp(&before, &f, sizeof f) == 0);
    }
}

static void check_invalid_storage(void)
{
    struct fixture f;
    memset(&f, 0xa5, sizeof f);
    zrf_grid g = watershed(&f);
    zrf_storage s = storage(&f), missing[] = {s, s, s, s, s}, short_buffer[] = {s, s, s, s};
    missing[0].cells = nullptr;
    missing[1].nodes = nullptr;
    missing[2].reaches = nullptr;
    missing[3].heap = nullptr;
    missing[4].order = nullptr;
    short_buffer[0].cell_capacity--;
    short_buffer[1].node_capacity--;
    short_buffer[2].reach_capacity--;
    short_buffer[3].scratch_capacity--;
    struct fixture before;
    memcpy(&before, &f, sizeof f);
    assert(zrf_build(g, s, nullptr) == ZCONTRACT_INVALID_ARG);
    assert(memcmp(&before, &f, sizeof f) == 0);
    for (size_t i = 0; i < sizeof missing / sizeof missing[0]; ++i) {
        assert(zrf_build(g, missing[i], &f.network) == ZCONTRACT_INVALID_ARG);
        assert(memcmp(&before, &f, sizeof f) == 0);
    }
    for (size_t i = 0; i < sizeof short_buffer / sizeof short_buffer[0]; ++i) {
        assert(zrf_build(g, short_buffer[i], &f.network) == ZCONTRACT_CAPACITY);
        assert(memcmp(&before, &f, sizeof f) == 0);
    }
    g.height_count--;
    assert(zrf_build(g, s, &f.network) == ZCONTRACT_CAPACITY);
    assert(memcmp(&before, &f, sizeof f) == 0);
}

static void check_invalid_queries(struct fixture *f)
{
    double before[N];
    memcpy(before, f->carved, sizeof before);
    assert(zrf_carve_terrain(&f->network, f->carved, N - 1) == ZCONTRACT_CAPACITY);
    assert(zrf_carve_terrain(nullptr, f->carved, N) == ZCONTRACT_INVALID_ARG);
    assert(zrf_carve_terrain(&f->network, nullptr, N) == ZCONTRACT_INVALID_ARG);
    assert(memcmp(before, f->carved, sizeof before) == 0);
    zrf_flow flow;
    unsigned char original[sizeof flow];
    memset(&flow, 0xa5, sizeof flow);
    memcpy(original, &flow, sizeof flow);
    assert(zrf_sample_flow(&f->network, INFINITY, 0.0, &flow) == ZCONTRACT_INVALID_ARG);
    assert(zrf_sample_flow(&f->network, 0.0, NAN, &flow) == ZCONTRACT_INVALID_ARG);
    assert(zrf_sample_flow(nullptr, 0.0, 0.0, &flow) == ZCONTRACT_INVALID_ARG);
    assert(zrf_sample_flow(&f->network, 0.0, 0.0, nullptr) == ZCONTRACT_INVALID_ARG);
    assert(memcmp(original, &flow, sizeof flow) == 0);
}

int main(void)
{
    struct fixture f = {0};
    zrf_grid g = watershed(&f);
    assert(zrf_build(g, storage(&f), &f.network) == ZCONTRACT_OK);
    assert(f.cells[2 * W + 3].filled_m == 29.0);
    check_routes(&f, N);
    check_confluence(&f);
    check_carving(&f);
    check_samples(&f);
    check_flat();
    check_invalid_grid();
    check_invalid_storage();
    check_invalid_queries(&f);
    uint64_t digest = digest_watershed(&f);
    assert(digest == UINT64_C(0xbf1ca26726c41394));
    printf("%016" PRIx64 "\n", digest);
    return 0;
}
