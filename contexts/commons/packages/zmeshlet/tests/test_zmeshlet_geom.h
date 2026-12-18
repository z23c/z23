/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#ifndef TEST_ZMESHLET_GEOM_H
#define TEST_ZMESHLET_GEOM_H

/* Geometry pipeline qualification, included once by test_zmeshlet.c after its
 * hash helpers. */
#include "zmeshlet/zmeshlet.h"


#define SPHERE_VERTS 2562u
#define SPHERE_INDICES 15360u
#define SPHERE_MESHLETS 128u
#define GRID_SIDE 41u

static struct zmsh_vec3 ball_pos[SPHERE_VERTS], grid_pos[GRID_SIDE * GRID_SIDE];
static uint32_t ball_idx[SPHERE_INDICES], grid_idx[6 * (GRID_SIDE - 1) * (GRID_SIDE - 1)];
static uint32_t ball_verts, ball_size;
static struct zmsh_meshlet parts[SPHERE_MESHLETS];
static uint32_t part_ids[SPHERE_INDICES], part_count;
static uint8_t part_local[SPHERE_INDICES];
static _Alignas(double) unsigned char scratch[1u << 20];
static uint32_t lod_a[SPHERE_INDICES], lod_b[SPHERE_INDICES], chain[4 * SPHERE_INDICES];

static uint32_t ball_vertex(double x, double y, double z)
{
    double s = 1 / sqrt(x * x + y * y + z * z);
    struct zmsh_vec3 p = {(float)(x * s), (float)(y * s), (float)(z * s)};
    for (uint32_t i = 0; i < ball_verts; ++i)
        if (ball_pos[i].x == p.x && ball_pos[i].y == p.y && ball_pos[i].z == p.z) return i;
    assert(ball_verts < SPHERE_VERTS);
    ball_pos[ball_verts] = p;
    return ball_verts++;
}

static uint32_t midpoint(uint32_t a, uint32_t b)
{
    struct zmsh_vec3 p = ball_pos[a], q = ball_pos[b];
    return ball_vertex((double)p.x + q.x, (double)p.y + q.y, (double)p.z + q.z);
}

/* Depth-first order keeps each 64-triangle patch contiguous. */
static void subdivide(uint32_t a, uint32_t b, uint32_t c, unsigned depth)
{
    if (!depth) {
        ball_idx[ball_size++] = a;
        ball_idx[ball_size++] = b;
        ball_idx[ball_size++] = c;
        return;
    }
    uint32_t ab = midpoint(a, b), bc = midpoint(b, c), ca = midpoint(c, a);
    subdivide(a, ab, ca, depth - 1);
    subdivide(ab, b, bc, depth - 1);
    subdivide(ca, bc, c, depth - 1);
    subdivide(ab, bc, ca, depth - 1);
}

static void make_meshes(void)
{
    const double t = 1.6180339887498949;
    const double v[12][3] = {{-1,t,0},{1,t,0},{-1,-t,0},{1,-t,0},{0,-1,t},{0,1,t},
                             {0,-1,-t},{0,1,-t},{t,0,-1},{t,0,1},{-t,0,-1},{-t,0,1}};
    const uint8_t f[20][3] = {{0,11,5},{0,5,1},{0,1,7},{0,7,10},{0,10,11},{1,5,9},
        {5,11,4},{11,10,2},{10,7,6},{7,1,8},{3,9,4},{3,4,2},{3,2,6},{3,6,8},
        {3,8,9},{4,9,5},{2,4,11},{6,2,10},{8,6,7},{9,8,1}};
    for (unsigned i = 0; i < 12; ++i) ball_vertex(v[i][0], v[i][1], v[i][2]);
    for (unsigned i = 0; i < 20; ++i) subdivide(f[i][0], f[i][1], f[i][2], 4);
    assert(ball_verts == SPHERE_VERTS && ball_size == SPHERE_INDICES);
    uint32_t verts, bytes;
    assert(zmsh_build_meshlets(ball_pos, ball_verts, ball_idx, ball_size, 64, 64, parts,
        SPHERE_MESHLETS, part_ids, SPHERE_INDICES, part_local, SPHERE_INDICES,
        &part_count, &verts, &bytes));
    for (uint32_t i = 0; i < GRID_SIDE * GRID_SIDE; ++i) {
        float x = (float)(i % GRID_SIDE) / (GRID_SIDE - 1);
        float y = (float)(i / GRID_SIDE) / (GRID_SIDE - 1);
        grid_pos[i] = (struct zmsh_vec3){x, y, 0.3f * x * (1 - x) * y * y};
    }
    uint32_t n = 0;
    for (uint32_t i = 0; i < GRID_SIDE * (GRID_SIDE - 1); ++i) {
        if (i % GRID_SIDE == GRID_SIDE - 1) continue;
        const uint32_t cell[] = {i, i+1, i+GRID_SIDE+1, i, i+GRID_SIDE+1, i+GRID_SIDE};
        for (unsigned j = 0; j < 6; ++j) grid_idx[n++] = cell[j];
    }
    assert(n == sizeof grid_idx / sizeof grid_idx[0]);
}

static struct zml_cluster_view view_of(uint32_t i)
{
    const struct zmsh_meshlet *m = &parts[i];
    return (struct zml_cluster_view){ball_pos, ball_verts, part_ids + m->vert_offset,
        m->vert_count, part_local + m->tri_offset, m->tri_count};
}

/* Exact reference: n . (camera - a) in double precision. */
static double facing(struct zmsh_vec3 a, struct zmsh_vec3 b, struct zmsh_vec3 c,
                     struct zmsh_vec3 eye)
{
    double ux = (double)b.x - a.x, uy = (double)b.y - a.y, uz = (double)b.z - a.z;
    double vx = (double)c.x - a.x, vy = (double)c.y - a.y, vz = (double)c.z - a.z;
    return (uy*vz - uz*vy) * ((double)eye.x - a.x) + (uz*vx - ux*vz) * ((double)eye.y - a.y)
         + (ux*vy - uy*vx) * ((double)eye.z - a.z);
}

static bool any_front(uint32_t i, struct zmsh_vec3 eye)
{
    const struct zmsh_meshlet *m = &parts[i];
    for (uint32_t t = 0; t < m->tri_count; ++t) {
        const uint8_t *k = part_local + m->tri_offset + 3 * t;
        const uint32_t *id = part_ids + m->vert_offset;
        if (facing(ball_pos[id[k[0]]], ball_pos[id[k[1]]], ball_pos[id[k[2]]], eye) > 0)
            return true;
    }
    return false;
}

static void check_sphere(const struct zml_bounds *b, const struct zml_cluster_view *v,
                         float loose_radius)
{
    for (uint32_t i = 0; i < v->id_count; ++i) {
        struct zmsh_vec3 p = v->positions[v->vert_ids[i]];
        double x = (double)p.x - b->center[0], y = (double)p.y - b->center[1];
        double z = (double)p.z - b->center[2];
        assert(sqrt(x*x + y*y + z*z) <= b->radius);
    }
    assert(b->radius <= loose_radius * 1.000001f);
}

static void minimal_sphere(void)
{
    const struct zmsh_vec3 p[] = {{1,1,1}, {1,-1,-1}, {-1,1,-1}, {-1,-1,1},
                                  {0.9f,0.9f,0.9f}, {0,0,0}};
    const uint32_t ids[] = {4,5,0,1,2,3};
    const uint8_t tri[] = {0,1,2};
    struct zml_cluster_view v = {p, 6, ids, 6, tri, 1};
    struct zml_bounds b;
    assert(zml_compute_bounds(&v, &b));
    assert(fabs(b.radius - sqrt(3)) < 1e-5 && fabsf(b.center[0]) < 1e-5f);
    v.id_count = 65;
    assert(!zml_compute_bounds(&v, &b) && b.radius == 0 && b.cone.cutoff == 0);
}

static void cone_culling(void)
{
    static struct zml_bounds bounds[SPHERE_MESHLETS];
    for (uint32_t i = 0; i < part_count; ++i) {
        struct zml_cluster_view v = view_of(i);
        assert(zml_compute_bounds(&v, &bounds[i]));
        check_sphere(&bounds[i], &v, parts[i].bounds_radius);
        assert(bounds[i].cone.cutoff < 1);
        hash_float(bounds[i].radius);
        hash_float(bounds[i].cone.cutoff);
        for (unsigned j = 0; j < 3; ++j) hash_float(bounds[i].cone.apex[j]);
    }
    uint32_t total = 0, culled = 0, back = 0;
    const float range[] = {1.05f, 2, 5, 10, 100};
    for (unsigned r = 0; r < 5; ++r) {
        for (int k = 0; k < 125; ++k) {
            int x = k % 5 - 2, y = k / 5 % 5 - 2, z = k / 25 - 2;
            if (!x && !y && !z) continue;
            float s = range[r] / sqrtf((float)(x*x + y*y + z*z));
            struct zmsh_vec3 eye = {s * x, s * y, s * z};
            for (uint32_t i = 0; i < part_count; ++i) {
                bool shown = zml_cone_visible(&bounds[i].cone, eye);
                bool front = any_front(i, eye);
                assert(shown || !front); /* no false culls */
                if (range[r] != 5) continue;
                ++total;
                culled += !shown;
                back += !front;
            }
        }
    }
    printf("cone: %u meshlets, culled %.1f%% of views, %.1f%% of exactly backfacing\n",
           part_count, 100.0 * culled / total, 100.0 * culled / back);
    assert(culled * 100 >= total * 38 && culled * 100 <= total * 52);
    assert(culled * 100 >= back * 85);
}

/* One sound face plus one that has no reliable normal: the cone must give up. */
static void sliver_cone(void)
{
    const float height[] = {0, FLT_TRUE_MIN, 1e-20f};
    const uint32_t ids[] = {0,1,2,3,4,5};
    const uint8_t tri[] = {0,1,2, 3,4,5};
    for (unsigned i = 0; i < 3; ++i) {
        const struct zmsh_vec3 p[] = {{0,0,0}, {1,0,0}, {0,1,0},
                                      {0,0,0}, {1,1,1}, {2,2,2 + height[i]}};
        const struct zmsh_vec3 flat[] = {{0,0,0}, {1,0,0}, {0,1,0},
                                         {0,0,0}, {1,0,0}, {2,height[i],0}};
        const struct zmsh_vec3 *set[] = {p, flat};
        for (unsigned s = 0; s < 2; ++s) {
            struct zml_cluster_view v = {set[s], 6, ids, 6, tri, 2};
            struct zml_bounds b;
            assert(zml_compute_bounds(&v, &b) && b.radius > 0);
            assert(b.cone.cutoff >= 1);
            assert(zml_cone_visible(&b.cone, (struct zmsh_vec3){0,0,-5}));
        }
    }
}

static bool all_finite(const struct zmsh_vec3 *p, uint32_t n)
{
    for (uint32_t i = 0; i < n; ++i)
        if (!isfinite(p[i].x) || !isfinite(p[i].y) || !isfinite(p[i].z)) return false;
    return true;
}

static void extreme_extent(float lo, float hi)
{
    const struct zmsh_vec3 p[] = {{lo,0,0}, {hi,0,0}, {lo,1,0}};
    const uint32_t ids[] = {0,1,2};
    const uint8_t tri[] = {0,1,2};
    struct zml_cluster_view v = {p, 3, ids, 3, tri, 1};
    struct zml_packed_meshlet m;
    uint64_t words[3];
    uint8_t out[3];
    struct zmsh_vec3 pos[3];
    if (!zml_pack_meshlet(&v, p, &m, words, 3, out, 3)) {
        assert(!m.vert_count);
        return;
    }
    assert(zml_unpack_meshlet(&m, words, pos, nullptr, 3) && all_finite(pos, 3));
}

static void bad_descriptor(void)
{
    const struct zml_packed_meshlet good = {.step = {1,1,1}, .vert_count = 1};
    const uint64_t word = UINT64_C(0xfffffffff);
    struct zml_packed_meshlet bad[7];
    for (unsigned i = 0; i < 7; ++i) bad[i] = good;
    bad[0].origin[0] = NAN;
    bad[1].origin[1] = -INFINITY;
    bad[2].step[2] = INFINITY;
    bad[3].step[0] = NAN;
    bad[4].step[1] = -1;
    bad[5].step[2] = FLT_MAX / 2;
    bad[6].origin[0] = FLT_MAX;
    bad[6].step[0] = 1e35f;
    struct zmsh_vec3 pos = {7,7,7};
    assert(zml_unpack_meshlet(&good, &word, &pos, nullptr, 1) && pos.x == 4095);
    for (unsigned i = 0; i < 7; ++i) {
        pos.x = 7;
        assert(!zml_unpack_meshlet(&bad[i], &word, &pos, nullptr, 1) && pos.x == 7);
    }
}

static void extreme_frames(void)
{
    extreme_extent(0, FLT_MAX);
    extreme_extent(-FLT_MAX, 0);
    extreme_extent(-FLT_MAX, FLT_MAX);
    extreme_extent(FLT_MAX / 2, FLT_MAX);
    extreme_extent(NAN, 1);
    extreme_extent(0, INFINITY);
    bad_descriptor();
}

static double angle(struct zmsh_vec3 a, struct zmsh_vec3 b)
{
    double x = (double)a.y * b.z - (double)a.z * b.y;
    double y = (double)a.z * b.x - (double)a.x * b.z;
    double z = (double)a.x * b.y - (double)a.y * b.x;
    double d = (double)a.x * b.x + (double)a.y * b.y + (double)a.z * b.z;
    return atan2(sqrt(x*x + y*y + z*z), d) * 57.29577951308232;
}

static void oct_accuracy(void)
{
    double worst = 0;
    for (int x = -12; x <= 12; ++x)
        for (int y = -12; y <= 12; ++y)
            for (int z = -12; z <= 12; ++z) {
                if (!x && !y && !z) continue;
                struct zmsh_vec3 n = {(float)x, (float)y, (float)z};
                uint32_t code = zml_oct_encode(n);
                assert(code < 1u << 28);
                worst = fmax(worst, angle(n, zml_oct_decode(code)));
            }
    assert(worst < 0.02);
    assert(zml_oct_decode(zml_oct_encode((struct zmsh_vec3){0})).z == 1);
    assert(zml_oct_decode(zml_oct_encode((struct zmsh_vec3){NAN,0,0})).z == 1);
    assert(zml_oct_decode(zml_oct_encode((struct zmsh_vec3){0,0,-1})).z == -1);
}

static void pack_one(uint32_t i, size_t *packed, size_t *raw)
{
    struct zml_cluster_view v = view_of(i);
    struct zml_packed_meshlet m, again;
    uint64_t words[64], copy[64];
    uint8_t tris[372], tris2[372];
    struct zmsh_vec3 pos[64], nrm[64];
    assert(zml_pack_meshlet(&v, ball_pos, &m, words, 64, tris, 372));
    assert(zml_pack_meshlet(&v, ball_pos, &again, copy, 64, tris2, 372));
    assert(!memcmp(&m, &again, sizeof m) && !memcmp(words, copy, 8 * v.id_count));
    assert(!memcmp(tris, v.local_tris, 3 * v.tri_count));
    assert(zml_unpack_meshlet(&m, words, pos, nrm, 64));
    double extent = 0;
    for (unsigned a = 0; a < 3; ++a) extent = fmax(extent, 4095.0 * m.step[a]);
    for (uint32_t j = 0; j < v.id_count; ++j) {
        struct zmsh_vec3 p = ball_pos[v.vert_ids[j]];
        double x = (double)p.x - pos[j].x, y = (double)p.y - pos[j].y;
        double z = (double)p.z - pos[j].z;
        assert(sqrt(x*x + y*y + z*z) < 1e-3 * extent);
        assert(angle(p, nrm[j]) < 0.6);
        /* decoded positions requantize to the same 12-bit codes */
        assert((uint32_t)floorf((pos[j].x - m.origin[0]) / m.step[0] + 0.5f) ==
               (words[j] & 4095));
        hash_word((uint32_t)words[j]);
        hash_word((uint32_t)(words[j] >> 32));
    }
    *packed += zml_packed_bytes(v.id_count, v.tri_count);
    *raw += v.id_count * 24u + v.tri_count * 12u;
}

static void compression(void)
{
    size_t packed = 0, raw = 0;
    for (uint32_t i = 0; i < part_count; ++i) pack_one(i, &packed, &raw);
    size_t shared_raw = SPHERE_VERTS * 24u + SPHERE_INDICES * 4u;
    printf("pack: %zu bytes, %.2fx per-meshlet buffers, %.2fx shared-vertex mesh\n",
           packed, (double)raw / packed, (double)shared_raw / packed);
    assert(raw >= 3 * packed);
    assert(shared_raw * 10 >= packed * 25);
    struct zml_cluster_view v = view_of(0);
    struct zml_packed_meshlet m;
    uint64_t words[64];
    uint8_t tris[372];
    assert(!zml_pack_meshlet(&v, ball_pos, &m, words, v.id_count - 1, tris, 372));
    assert(!zml_pack_meshlet(&v, ball_pos, &m, words, 64, tris, 3 * v.tri_count - 1));
    assert(!zml_pack_meshlet(&v, nullptr, &m, words, 64, tris, 372) && !m.vert_count);
}

#include "test_zmeshlet_lod.h"

static void geometry(void)
{
    digest = UINT64_C(14695981039346656037);
    make_meshes();
    minimal_sphere();
    cone_culling();
    oct_accuracy();
    compression();
    simplify_case(ball_pos, ball_verts, ball_idx, ball_size, true, "sphere");
    simplify_case(grid_pos, GRID_SIDE * GRID_SIDE, grid_idx,
                  sizeof grid_idx / sizeof grid_idx[0], false, "grid");
    lod_chain();
    bad_simplify();
    sliver_cone();
    extreme_frames();
    flat_simplify();
    printf("zmeshlet geometry FNV-1a-64 %016" PRIx64 "\n", digest);
}

#endif
