/* SPDX-License-Identifier: Apache-2.0 */
#include "zbiome/zbiome.h"

#include <assert.h>
#include <float.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

static const struct zbio_world_cfg world = {243, 256, -0.1f, 0.25f, 0.91f};

static void check_sample(struct zbio_sample s)
{
    assert((unsigned)s.primary < ZBIO_COUNT);
    assert((unsigned)s.secondary < ZBIO_COUNT);
    assert(s.primary != s.secondary);
    assert(s.primary_weight >= 0.5f && s.primary_weight <= 1);
    assert(s.secondary_weight >= 0 && s.secondary_weight <= 0.5f);
    assert(fabs(s.primary_weight + s.secondary_weight - 1) < 1e-5);
    assert(s.tree_density >= 0 && s.tree_density <= 1);
    for (int i = 0; i < 3; ++i)
        assert(s.surface_rgb[i] >= 0 && s.surface_rgb[i] <= 1);
}

static struct zbio_sample classify(struct zbio_climate c)
{
    struct zbio_sample s;
    assert(zbio_classify(&c, 0, 0.8f, &s));
    check_sample(s);
    return s;
}

static void quadrants(void)
{
    const struct zbio_climate cases[ZBIO_COUNT] = {
        [ZBIO_OCEAN] = {-0.1f, 1, 0, 1},
        [ZBIO_BEACH] = {0.02f, 1, 0, 1},
        [ZBIO_DESERT] = {0.3f, 1, 0, 0},
        [ZBIO_SAVANNA] = {0.3f, 1, 0.5f, 0},
        [ZBIO_GRASSLAND] = {0.3f, 0.5f, 0.2f, 0},
        [ZBIO_TEMPERATE_FOREST] = {0.3f, 0.5f, 0.8f, 0},
        [ZBIO_RAINFOREST] = {0.3f, 1, 1, 0},
        [ZBIO_TAIGA] = {0.3f, 0.3f, 1, 0},
        [ZBIO_TUNDRA] = {0.3f, 0, 0, 0},
        [ZBIO_ALPINE] = {0.9f, 1, 1, 1},
        [ZBIO_RIVER] = {0.3f, 1, 0, 1}
    };
    for (unsigned i = 0; i < ZBIO_COUNT; ++i)
        assert((unsigned)classify(cases[i]).primary == i);
}

static void transitions(void)
{
    struct zbio_climate c = {0, 1, 0, 0};
    struct zbio_sample s = classify(c);
    assert(s.primary == ZBIO_OCEAN && s.secondary == ZBIO_BEACH);
    assert(s.primary_weight == 0.5f);
    c.elevation = 0.01f;
    s = classify(c);
    assert(s.primary == ZBIO_BEACH && s.secondary == ZBIO_OCEAN);
    assert(s.primary_weight > 0.5f && s.primary_weight < 1);
    c.elevation = 0.3f;
    c.river_factor = 0.8f;
    s = classify(c);
    assert(s.primary == ZBIO_DESERT && s.secondary == ZBIO_RIVER);
    assert(s.primary_weight == 0.5f);
    assert(fabs(s.surface_rgb[0] - 0.495) < 1e-6);
    assert(fabs(s.tree_density - 0.005) < 1e-6);
    c.river_factor = 0.81f;
    s = classify(c);
    assert(s.primary == ZBIO_RIVER && s.secondary == ZBIO_DESERT);
    assert(s.primary_weight > 0.5f && s.primary_weight < 1);
}

static enum zbio_kind point(const struct zbio_world_cfg *cfg, double x, double z)
{
    struct zbio_climate c;
    struct zbio_sample s;
    assert(zbio_eval_climate(cfg, x, z, &c));
    assert(fabs(c.elevation) <= 1);
    assert(c.temperature >= 0 && c.temperature <= 1);
    assert(c.moisture >= 0 && c.moisture <= 1);
    assert(c.river_factor >= 0 && c.river_factor <= 1);
    assert(zbio_classify(&c, cfg->sea_level, cfg->river_threshold, &s));
    check_sample(s);
    return s.primary;
}

static uint64_t region(uint64_t seed)
{
    struct zbio_world_cfg cfg = world;
    cfg.seed = seed;
    enum zbio_kind grid[128 * 96];
    uint32_t counts[ZBIO_COUNT], actual[ZBIO_COUNT] = {0};
    memset(counts, 0xff, sizeof counts);
    assert(zbio_sample_region(&cfg, -512, -256, 37, 128, 96, grid, counts));
    uint64_t hash = UINT64_C(14695981039346656037);
    for (int i = 0; i < 128 * 96; ++i) {
        assert(grid[i] == point(&cfg, -512 + i % 128 * 37, -256 + i / 128 * 37));
        ++actual[grid[i]];
        hash = (hash ^ grid[i]) * UINT64_C(1099511628211);
    }
    unsigned distinct = 0, total = 0;
    for (int i = 0; i < ZBIO_COUNT; ++i) {
        assert(counts[i] == actual[i]);
        total += counts[i];
        distinct += counts[i] != 0;
    }
    assert(total == 128 * 96 && distinct >= 5);
    return hash;
}

static void zeroed(const void *data, size_t n)
{
    const unsigned char *bytes = data;
    for (size_t i = 0; i < n; ++i)
        assert(bytes[i] == 0);
}

static void bad_points(void)
{
    struct zbio_climate c;
    struct zbio_sample s;
    memset(&c, 0xff, sizeof c);
    assert(!zbio_eval_climate(&world, NAN, 0, &c));
    zeroed(&c, sizeof c);
    assert(!zbio_eval_climate(&world, 0, DBL_MAX, &c));
    assert(!zbio_eval_climate(NULL, 0, 0, &c));
    assert(!zbio_eval_climate(&world, 0, 0, NULL));
    memset(&s, 0xff, sizeof s);
    c.moisture = NAN;
    assert(!zbio_classify(&c, 0, 0, &s));
    zeroed(&s, sizeof s);
    c.moisture = 1.1f;
    assert(!zbio_classify(&c, 0, 0, &s));
    assert(!zbio_classify(NULL, 0, 0, &s));
    assert(!zbio_classify(&c, 0, 0, NULL));
}

static void bad_regions(void)
{
    enum zbio_kind grid[2] = {ZBIO_ALPINE, ZBIO_TAIGA};
    uint32_t counts[ZBIO_COUNT];
    memset(counts, 0xff, sizeof counts);
    assert(!zbio_sample_region(&world, 0, 0, 1, UINT32_MAX, UINT32_MAX, grid, counts));
    zeroed(counts, sizeof counts);
    assert(!zbio_sample_region(&world, 0, 0, 1, 65537, 1, grid, counts));
    assert(grid[0] == ZBIO_ALPINE && grid[1] == ZBIO_TAIGA);
    assert(!zbio_sample_region(&world, 0, 0, DBL_MAX, 2, 1, grid, counts));
    zeroed(grid, sizeof grid);
    assert(!zbio_sample_region(&world, 0, 0, NAN, 1, 1, grid, counts));
    assert(!zbio_sample_region(&world, 0, 0, 0, 1, 1, grid, counts));
    assert(!zbio_sample_region(&world, 0, 0, 1, 0, 1, grid, counts));
    assert(!zbio_sample_region(&world, 0, 0, 1, 1, 1, NULL, counts));
    assert(!zbio_sample_region(&world, 0, 0, 1, 1, 1, grid, NULL));
}

static void configuration(void)
{
    struct zbio_world_cfg cfg = world;
    struct zbio_climate a, b;
    cfg.seed = 0;
    cfg.sea_level = -1;
    cfg.temp_lapse_rate = 0;
    assert(zbio_eval_climate(&cfg, 0, 0, &a));
    cfg.temp_lapse_rate = 1;
    assert(zbio_eval_climate(&cfg, 0, 0, &b));
    assert(a.temperature > b.temperature);
    assert(a.elevation == b.elevation && a.moisture == b.moisture);
    cfg.scale_m = 0;
    assert(!zbio_eval_climate(&cfg, 0, 0, &b));
    cfg = world;
    cfg.sea_level = NAN;
    assert(!zbio_eval_climate(&cfg, 0, 0, &b));
    cfg = world;
    cfg.temp_lapse_rate = -1;
    assert(!zbio_eval_climate(&cfg, 0, 0, &b));
    cfg = world;
    cfg.river_threshold = INFINITY;
    assert(!zbio_eval_climate(&cfg, 0, 0, &b));
}

static void surfaces(void)
{
    struct zbio_surface s;
    for (int i = 0; i < 1000; ++i) {
        assert(zbio_surface_eval(2.0*i/999-1,i%17/16.,i%37/36.,i%23/22.,&s));
        assert(s.sand >= 0 && s.vegetation >= 0 && s.rock >= 0 && s.snow >= 0);
        assert(fabs(s.sand+s.vegetation+s.rock+s.snow-1) <= 1e-6);
    }
    assert(zbio_surface_eval(.95,.2,.5,0,&s) && s.kind == ZBIO_SNOW_PEAK && s.snow == 1);
    assert(zbio_surface_eval(.5,.2,.5,1,&s) && s.kind == ZBIO_ALPINE_CLIFF && s.rock == 1);
    assert(!zbio_surface_eval(.5,.2,.5,NAN,&s));
}

static void frames(const struct zbio_road *r)
{
    struct zbio_frame f, a, b;
    for (size_t i = 0; i < r->count; ++i) {
        struct zbio_knot k = r->knots[i];
        assert(zbio_road_eval(r,k.arc,&f));
        assert(f.position.x == k.point.x && f.position.z == k.point.z);
        if (i && i+1 < r->count) {
            assert(zbio_road_eval(r,k.arc-1e-6,&a));
            assert(zbio_road_eval(r,k.arc+1e-6,&b));
            assert(hypot(a.tangent.x-b.tangent.x,a.tangent.z-b.tangent.z) < 1e-5);
        }
    }
    for (int i = 0; i < 256; ++i) {
        double d, w;
        assert(zbio_road_eval(r,r->knots[r->count-1].arc*(i/256.),&f));
        assert(fabs(hypot(f.tangent.x,f.tangent.z)-1) < 1e-12);
        assert(fabs(f.normal.x*f.tangent.x+f.normal.z*f.tangent.z) < 1e-12);
        assert(zbio_road_distance(r,f.position,&d,&w) && d < 0 && w == 1);
    }
    assert(!zbio_road_eval(r,NAN,&f));
}

static void roads(void)
{
    struct zbio_point p[] = {{0,0},{10,0},{0,0}};
    struct zbio_knot k[3];
    struct zbio_road r;
    double d, w;
    assert(!zbio_road_init(&r,p,3,1,2,k));
    assert(!zbio_road_init(&r,p,2,1,1e-12,k));
    assert(zbio_road_init(&r,p,2,1,2,k));
    assert(zbio_road_distance(&r,(struct zbio_point){5,2},&d,&w));
    assert(fabs(d+1) < 1e-12 && fabs(w-.5) < 1e-12);
    assert(zbio_road_distance(&r,(struct zbio_point){14,0},&d,&w));
    assert(fabs(d-1) < 1e-12 && w == 0);
    p[0].x = INFINITY;
    assert(!zbio_road_distance(&r,p[0],&d,&w));
    assert(!zbio_road_init(&r,p,2,1,2,k));
    struct zbio_point back[] = {{1e9-1,nextafter(1e9,0)},{1e9,1e9},{1e9-1,1e9}};
    assert(!zbio_road_init(&r,back,3,1,2,k));
    struct zbio_point turn[] = {{1e9-1,1e9-1},{1e9,1e9},{1e9-1,1e9}};
    struct zbio_frame f;
    assert(zbio_road_init(&r,turn,3,1,2,k));
    assert(zbio_road_eval(&r,nextafter(k[1].arc,2),&f) && f.tangent.z > .2);
}

static void cusps(void)
{
    struct zbio_point p[] = {{0,0},{1,0},{0,1e-5},{1,2e-5}};
    struct zbio_knot k[4];
    struct zbio_road r;
    assert(!zbio_road_init(&r,p,4,1,2,k));
}

static bool site(struct zbio_point p, void *context, struct zbio_site *v)
{
    (void)context;
    *v = (struct zbio_site){p.x/100,.5,p.z/100,1-p.z/100};
    return true;
}

static void corridors(void)
{
    struct zbio_point path[] = {{0,5},{30,5},{30,20},{0,20}}, points[100];
    struct zbio_knot knots[4];
    struct zbio_road roads[2];
    size_t grid[43*43], active[100], n;
    assert(zbio_road_init(roads,path,2,1,2,knots));
    assert(zbio_road_init(roads+1,path+2,2,2,2,knots+2));
    struct zbio_scatter cfg = {.max={30,30}, .min_dist=1, .seed=7,
                               .roads=roads, .road_count=2};
    assert(zbio_scatter_points(&cfg,points,100,active,grid,43*43,&n) && n == 100);
    for (size_t i = 0; i < n; ++i) {
        assert(fabs(points[i].z-5) > 3);
        assert(fabs(points[i].z-20) > 4);
    }
}

static void scatter(void)
{
    const struct zbio_point p[] = {{0,65},{17,72},{22,69},{75,80},{100,62}};
    struct zbio_knot knots[5];
    struct zbio_road road;
    assert(zbio_road_init(&road,p,5,2,1,knots));
    frames(&road);
    struct zbio_scatter c = {{0,0},{100,100},2,535,&road,1,site,NULL,
                             .1,.7,.45,1u << ZBIO_TEMPERATE_FOREST};
    struct zbio_point trees[700], replay[700];
    size_t grid[72*72], active[700], n, m;
    size_t cells = zbio_grid_size(&c);
    assert(cells == 72*72);
    assert(zbio_scatter_points(&c,trees,700,active,grid,cells,&n));
    assert(n >= 250 && n < 700);
    for (size_t i = 0; i < n; ++i) {
        double d, w;
        assert(trees[i].x >= 10 && trees[i].x <= 70 && trees[i].z >= 55 && trees[i].z < 100);
        assert(zbio_road_distance(&road,trees[i],&d,&w) && d > 0 && w == 0);
        for (size_t j = 0; j < i; ++j)
            assert(hypot(trees[i].x-trees[j].x,trees[i].z-trees[j].z) >= c.min_dist-1e-9);
    }
    assert(zbio_scatter_points(&c,replay,700,active,grid,cells,&m));
    assert(n == m && zbio_digest(trees,n) == zbio_digest(replay,m));
    assert(zbio_digest(trees,n) == UINT64_C(0x431fd9c4ca702f6e));
    printf("%zu trees %016" PRIx64 "\n", n, zbio_digest(trees,n));
    c.biome_mask = 1u << ZBIO_DESERT;
    assert(zbio_scatter_points(&c,trees,700,active,grid,cells,&m) && !m);
    assert(!zbio_scatter_points(&c,trees,0,active,grid,cells,&m));
    assert(!zbio_scatter_points(&c,trees,700,active,grid,cells-1,&m));
    c.min_dist = 0;
    assert(!zbio_scatter_points(&c,trees,700,active,grid,cells,&m));
    c.min_dist = -1;
    assert(!zbio_grid_size(&c));
    c.min_dist = 2;
    c.min.x = NAN;
    assert(!zbio_grid_size(&c));
    c.min.x = 0;
    c.max.z = INFINITY;
    assert(!zbio_grid_size(&c));
}

int main(void)
{
    surfaces();
    roads();
    cusps();
    scatter();
    corridors();
    quadrants();
    transitions();
    bad_points();
    bad_regions();
    configuration();
    uint64_t hash = region(243);
    assert(hash == UINT64_C(0xb4df05c9e32da8a2));
    assert(hash == region(243));
    assert(hash != region(UINT64_MAX));
    assert(hash != region(0));
    printf("FNV-1a-64 %016" PRIx64 "\n", hash);
    return 0;
}
