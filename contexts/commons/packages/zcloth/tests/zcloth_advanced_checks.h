/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
/* Qualification of the advanced subsystems, included by test_zcloth.c. */
#include "zcloth/zcloth.h"

enum { big = 512, big_links = 6*big, tet_cap = 48 };
static Vec bp[big], bo[big], bv[big], brest[big];
static float bw[big];
static struct zcl_dist_constraint bl[big_links];
static uint32_t cell_start[1025], entries[big], tri[6*big];
static struct zcl_cloth big_cloth;
static uint8_t torn[big_links];

_Static_assert(sizeof(struct zcl_dist_constraint) == 24,
               "legacy distance constraint ABI");

/* Two 10x10 sheets lying flat in one cloth, the second above and shifted. */
static void stack_sheets(float gap, float shift)
{
    enum { side = 10, half = side*side };
    static struct zcl_dist_constraint second[6*half];
    struct zcl_cloth a, b;
    assert(zcl_cloth_init_grid(&a, side, side, 0.1f, 0.01f, 1e-7f, 0.01f,
                               bp, bo, bv, bw, bl, 6*half));
    assert(zcl_cloth_init_grid(&b, side, side, 0.1f, 0.01f, 1e-7f, 0.01f,
                               bp+half, bo+half, bv+half, bw+half, second, 6*half));
    for (unsigned i = 0; i < 2*half; ++i) {
        float lift = i < half ? 0.05f : 0.05f+gap, off = i < half ? 0 : shift;
        bp[i] = bo[i] = (Vec){bp[i].x+off, lift, -bp[i].y+off};
        brest[i] = bp[i];
    }
    for (unsigned i = 0; i < b.constraint_count; ++i) {
        a.constraints[a.constraint_count+i] = second[i];
        a.constraints[a.constraint_count+i].a += half;
        a.constraints[a.constraint_count+i].b += half;
    }
    a.constraint_count += b.constraint_count;
    a.vert_count = 2*half;
    big_cloth = a;
}

static double closest_between_layers(void)
{
    double best = DBL_MAX;
    for (unsigned i = 0; i < 100; ++i)
        for (unsigned j = 100; j < 200; ++j)
            best = fmin(best, distance(bp[i], bp[j]));
    return best;
}

static double drop_sheets(float shift, bool contacts_on)
{
    const float thick = 0.08f;
    stack_sheets(0.3f, shift);
    struct zcl_selfcol self = {.min_thickness=thick, .friction=0.3f,
        .rest_pos=brest, .cell_start=cell_start, .table_size=1024,
        .entries=entries, .iterations=2};
    struct zcl_cloth_advanced adv = {.selfcol=contacts_on ? &self : NULL};
    struct zcl_collider floor = {.kind=ZCL_COL_PLANE, .b={0,1,0}, .friction=0.5f};
    double closest = DBL_MAX;
    for (int frame = 0; frame < 120; ++frame) {
        assert(zcl_cloth_step_advanced(&big_cloth, &adv, &floor, 1, 1.0f/60, 8, 4));
        closest = fmin(closest, closest_between_layers());
        for (unsigned i = 0; i < 200; ++i)
            assert(isfinite(distance(bp[i], (Vec){0})) &&
                   isfinite(distance(bv[i], (Vec){0})));
    }
    return closest;
}

static void self_collision(void)
{
    double aligned = drop_sheets(0, true), pocket = drop_sheets(0.05f, true);
    double without = drop_sheets(0, false);
    printf("layer separation %.4f %.4f, without %.4f\n", aligned, pocket, without);
    assert(aligned >= 0.85*0.08 && pocket >= 0.85*0.08);
    assert(without < 0.02);
}

static void billow(void)
{
    enum { fx = 16, fy = 11, count = fx*fy };
    assert(zcl_cloth_init_grid(&big_cloth, fx, fy, 0.1f, 0.002f, 1e-6f, 0.05f,
                               bp, bo, bv, bw, bl, big_links));
    uint32_t tris = 0;
    assert(!zcl_cloth_grid_triangles(fx, fy, tri, 2*(fx-1)*(fy-1)-1, &tris));
    assert(zcl_cloth_grid_triangles(fx, fy, tri, 2*(fx-1)*(fy-1), &tris));
    assert(tris == 2*(fx-1)*(fy-1));
    for (unsigned i = 0; i < count; ++i) /* start broadside to the wind */
        bp[i] = bo[i] = (Vec){0, bp[i].y, bp[i].x};
    for (unsigned y = 0; y < fy; ++y)
        assert(zcl_cloth_pin(&big_cloth, y*fx, true, 0));
    struct zcl_aero aero = {.tris=tri, .tri_count=tris, .wind={12,0,0},
        .air_density=1.2f, .drag=1.2f, .lift=0.8f};
    struct zcl_cloth_advanced adv = {.aero=&aero};
    double mean = 0, low = DBL_MAX, high = -DBL_MAX, fastest = 0;
    for (int frame = 0; frame < 360; ++frame) {
        assert(zcl_cloth_step_advanced(&big_cloth, &adv, NULL, 0, 1.0f/60, 4, 12));
        if (frame < 240)
            continue;
        const Vec tip = bp[(fy/2)*fx+fx-1];
        low = fmin(low, tip.z);
        high = fmax(high, tip.z);
        for (unsigned y = 0; y < fy; ++y)
            mean += bp[y*fx+fx-1].x/(120.0*fy);
        for (unsigned i = 0; i < count; ++i)
            fastest = fmax(fastest, distance(bv[i], (Vec){0}));
    }
    printf("free edge mean x %.3f of 1.5, tip z %.3f..%.3f, peak speed %.2f\n",
           mean, low, high, fastest);
    assert(mean > 0.7*1.5);
    assert(high-low > 0.005 && fastest < 24);
    for (unsigned i = 0; i < big_cloth.constraint_count; ++i)
        assert(distance(bp[bl[i].a], bp[bl[i].b]) < 1.2*bl[i].rest_len);
    tri[0] = count;
    assert(!zcl_cloth_step_advanced(&big_cloth, &adv, NULL, 0, 0.01f, 1, 1));
    assert(!zcl_cloth_apply_aero(&big_cloth, &aero, 0.01f));
}

static void tearing(void)
{
    assert(grid(cap, 0.2f));
    memset(torn, 0, sizeof(torn));
    for (unsigned i = 0; i < c.constraint_count; ++i)
        c.constraints[i].compliance = 0.001f;
    struct zcl_tear_report report;
    for (unsigned i = 0; i < n; ++i)
        p[i] = (Vec){p[i].x*1.2f, p[i].y*1.2f, 0};
    assert(zcl_cloth_tear_links(&c, 1.5f, torn, &report));
    assert(!report.torn_now && !report.torn_total && !report.released_energy_j);
    for (unsigned i = 0; i < n; ++i) /* undo, then open a seam after column 3 */
        p[i] = (Vec){p[i].x/1.2f + (i%cols > 3 ? 0.4f : 0), p[i].y/1.2f, 0};
    unsigned crossing = 0;
    for (unsigned i = 0; i < c.constraint_count; ++i)
        crossing += (links[i].a%cols <= 3) != (links[i].b%cols <= 3);
    assert(zcl_cloth_tear_links(&c, 1.5f, torn, &report));
    assert(report.torn_now == crossing && report.torn_total == crossing);
    assert(report.released_energy_j > 0);
    for (unsigned i = 0; i < c.constraint_count; ++i)
        assert(torn[i] == ((links[i].a%cols <= 3) != (links[i].b%cols <= 3)));
    assert(zcl_cloth_tear_links(&c, 1.5f, torn, &report));
    assert(!report.torn_now && report.torn_total == crossing);
    c.gravity[1] = 0;
    float held = p[4].x - p[3].x;
    struct zcl_cloth_advanced kept = {.torn_flags=torn};
    assert(zcl_cloth_step_advanced(&c, &kept, NULL, 0, 0.1f, 4, 8));
    assert(fabsf(p[4].x - p[3].x - held) < 1e-4f); /* torn links pull nothing */
    assert(!zcl_cloth_tear_links(&c, 1, torn, &report));
}

/* A 2x2x2 block of cubes, six positively oriented tetrahedra each. */
static struct zcl_nh_tet nh[tet_cap];

static uint32_t block(void)
{
    static const unsigned char order[6][2] = {{1,3},{3,2},{2,6},{6,4},{4,5},{5,1}};
    for (unsigned i = 0; i < 27; ++i) {
        bp[i] = bo[i] = brest[i] = (Vec){0.1f*(i%3), 0.1f*(i/3%3), 0.1f*(i/9)};
        bv[i] = (Vec){0};
        bw[i] = 20;
    }
    uint32_t count = 0;
    for (unsigned cell = 0; cell < 8; ++cell) {
        uint32_t base = cell%2 + 3*(cell/2%2) + 9*(cell/4);
        uint32_t corner[8];
        for (unsigned k = 0; k < 8; ++k)
            corner[k] = base + k%2 + 3*(k/2%2) + 9*(k/4);
        for (unsigned t = 0; t < 6; ++t) {
            uint32_t v[4] = {corner[0], corner[order[t][0]], corner[order[t][1]],
                             corner[7]};
            assert(zcl_cloth_nh_tet_init(&nh[count++], brest, 27, v, 2e-4f, 2e-6f));
        }
    }
    big_cloth = (struct zcl_cloth){.pos=bp, .prev_pos=bo, .vel=bv, .inv_mass=bw,
        .vert_count=27, .damping=0.02f};
    return count;
}

static double tet_volume(const struct zcl_nh_tet *t)
{
    Vec o = bp[t->v[0]];
    double m[3][3];
    for (unsigned k = 0; k < 3; ++k) {
        Vec q = bp[t->v[k+1]];
        m[k][0] = (double)q.x-o.x;
        m[k][1] = (double)q.y-o.y;
        m[k][2] = (double)q.z-o.z;
    }
    return (m[0][0]*(m[1][1]*m[2][2]-m[1][2]*m[2][1])
          - m[0][1]*(m[1][0]*m[2][2]-m[1][2]*m[2][0])
          + m[0][2]*(m[1][0]*m[2][1]-m[1][1]*m[2][0]))/6;
}

static void recover(uint32_t tets, const char *label)
{
    struct zcl_cloth_advanced adv = {.nh=nh, .nh_count=tets};
    double drift = 0;
    for (int frame = 0; frame < 180; ++frame) {
        assert(zcl_cloth_step_advanced(&big_cloth, &adv, NULL, 0, 1.0f/60, 8, 4));
        for (unsigned i = 0; i < 27; ++i)
            assert(distance(bp[i], (Vec){0.1f,0.1f,0.1f}) < 1);
        double now = 0;
        for (uint32_t i = 0; i < tets; ++i)
            now += tet_volume(&nh[i]);
        drift = fmax(drift, fabs(now/0.008 - 1));
    }
    double volume = 0, worst = 0;
    for (uint32_t i = 0; i < tets; ++i) {
        assert(tet_volume(&nh[i]) > 0);
        volume += tet_volume(&nh[i]);
    }
    for (unsigned i = 0; i < 27; ++i)
        for (unsigned j = 0; j < i; ++j)
            worst = fmax(worst, fabs(distance(bp[i], bp[j]) /
                                     distance(brest[i], brest[j]) - 1));
    printf("%s: worst per-frame volume error %.5f\n", label, drift);
    assert(drift < 0.03);
    printf("%s: volume ratio %.5f, worst length error %.5f\n",
           label, volume/0.008, worst);
    assert(fabs(volume/0.008 - 1) < 0.03 && worst < 0.03);
}

static void neo_hookean(void)
{
    uint32_t tets = block();
    for (unsigned i = 0; i < 27; ++i)
        bp[i].y *= 0.7f;
    recover(tets, "squash");
    tets = block();
    bp[13] = (Vec){0.32f, 0.1f, 0.1f}; /* centre pushed out through a face */
    unsigned inverted = 0;
    for (uint32_t i = 0; i < tets; ++i)
        inverted += tet_volume(&nh[i]) < 0;
    assert(inverted > 0);
    recover(tets, "inverted");
    tets = block();
    uint32_t flipped[4] = {nh[0].v[0], nh[0].v[2], nh[0].v[1], nh[0].v[3]};
    struct zcl_nh_tet before = nh[0];
    assert(!zcl_cloth_nh_tet_init(&nh[0], brest, 27, flipped, 0, 0));
    assert(nh[0].v[1] == before.v[1]);
    nh[0].v[0] = 27;
    struct zcl_cloth_advanced adv = {.nh=nh, .nh_count=tets};
    assert(!zcl_cloth_step_advanced(&big_cloth, &adv, NULL, 0, 0.01f, 1, 1));
}

static void standalone(void)
{
    particles(3);
    p[1].x = 0.05f;
    p[2] = (Vec){1, 0, 0};
    struct zcl_selfcol self = {.min_thickness=0.1f, .cell_start=cell_start,
        .table_size=1, .entries=entries, .iterations=1}; /* one shared bucket */
    uint32_t contacts = 9;
    assert(zcl_cloth_self_collide(&c, &self, &contacts) && contacts == 1);
    assert(fabs(distance(p[0], p[1]) - 0.1) < 1e-6 && p[2].x == 1);
    self.rest_pos = brest; /* joined at rest, so left alone */
    brest[0] = brest[1] = brest[2] = (Vec){0};
    p[1].x = p[0].x;
    assert(zcl_cloth_self_collide(&c, &self, &contacts) && !contacts);
    self.table_size = 0;
    assert(!zcl_cloth_self_collide(&c, &self, &contacts));
    particles(3);
    p[1].y = 1;
    p[2].z = 1;
    static const uint32_t face[3] = {0, 1, 2};
    struct zcl_aero aero = {.tris=face, .tri_count=1, .wind={5,0,0},
        .air_density=1.2f, .drag=1};
    assert(zcl_cloth_apply_aero(&c, &aero, 0.01f));
    assert(v[0].x > 0 && v[0].x < 5 && !v[0].y && !v[0].z && p[0].x == 0);
}

/* Thickness contact whose normal impulse leaves float range on one particle:
 * neither velocity nor position of the pair may change. */
static void selfcol_overflow(void)
{
    for (unsigned big_one = 0; big_one < 2; ++big_one) {
        particles(2);
        p[1] = (Vec){0.02f, 0.02f, 0.02f};
        v[big_one] = big_one ? (Vec){-FLT_MAX, -FLT_MAX, FLT_MAX}
                             : (Vec){FLT_MAX, FLT_MAX, -FLT_MAX};
        Vec pos_before[2] = {p[0], p[1]}, vel_before[2] = {v[0], v[1]};
        struct zcl_selfcol self = {.min_thickness=0.1f, .cell_start=cell_start,
            .table_size=16, .entries=entries, .iterations=1};
        uint32_t found = 9;
        assert(!zcl_cloth_self_collide(&c, &self, &found) && !found);
        assert(!memcmp(p, pos_before, sizeof(pos_before)));
        assert(!memcmp(v, vel_before, sizeof(vel_before)));
    }
}

static void tearing_while_stepping(void)
{
    assert(grid(cap, 0.2f));
    for (unsigned i = 0; i < n; ++i)
        if (i%cols > 3)
            p[i].x = old[i].x = p[i].x + 0.4f;
    struct zcl_tear_report report = {.torn_now=99};
    memset(torn, 0, sizeof(torn));
    struct zcl_cloth_advanced adv = {.tear_threshold=1.5f, .tear_report=&report};
    Vec first = p[4];
    assert(!zcl_cloth_step_advanced(&c, &adv, NULL, 0, 0.01f, 3, 2)); /* no flags */
    assert(!zcl_cloth_tear_links(&c, 1.5f, NULL, &report));
    assert(!memcmp(&first, &p[4], sizeof(first)) && report.torn_now == 99);
    adv.torn_flags = torn;
    for (unsigned i = 0; i < n; ++i)
        w[i] = 0;
    assert(zcl_cloth_step_advanced(&c, &adv, NULL, 0, 0.01f, 3, 2));
    assert(report.torn_now && report.torn_now == report.torn_total);
    adv.tear_threshold = 0.5f;
    assert(!zcl_cloth_step_advanced(&c, &adv, NULL, 0, 0.01f, 1, 1));
}
