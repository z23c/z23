/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#ifndef TEST_ZMESHLET_LOD_H
#define TEST_ZMESHLET_LOD_H

/* Simplifier qualification; uses the fixtures of test_zmeshlet_geom.h. */

/* Every triangle has distinct corners and faces outward (sphere) or up. */
static void check_faces(const struct zmsh_vec3 *p, const uint32_t *idx, uint32_t n,
                        bool sphere)
{
    for (uint32_t i = 0; i < n; i += 3) {
        const uint32_t *k = idx + i;
        assert(k[0] != k[1] && k[1] != k[2] && k[0] != k[2]);
        struct zmsh_vec3 eye = {0, 0, 1000};
        if (sphere) eye = (struct zmsh_vec3){0};
        double side = facing(p[k[0]], p[k[1]], p[k[2]], eye);
        assert(sphere ? side < 0 : side > 0);
    }
}

static void check_closed(const uint32_t *idx, uint32_t n)
{
    static uint8_t use[SPHERE_VERTS][SPHERE_VERTS];
    memset(use, 0, sizeof use);
    for (uint32_t i = 0; i < n; ++i)
        ++use[idx[i]][idx[i - i % 3 + (i + 1) % 3]];
    for (uint32_t i = 0; i < n; ++i)
        assert(use[idx[i - i % 3 + (i + 1) % 3]][idx[i]] == 1);
}

/* The boundary is straight in x/y, so a preserved border keeps unit area. */
static void check_square(const uint32_t *idx, uint32_t n)
{
    double area = 0;
    unsigned corners = 0;
    for (uint32_t i = 0; i < n; i += 3) {
        struct zmsh_vec3 a = grid_pos[idx[i]], b = grid_pos[idx[i+1]], c = grid_pos[idx[i+2]];
        area += 0.5 * (((double)b.x - a.x) * ((double)c.y - a.y) -
                       ((double)b.y - a.y) * ((double)c.x - a.x));
    }
    for (uint32_t i = 0; i < n; ++i) {
        struct zmsh_vec3 p = grid_pos[idx[i]];
        if ((p.x == 0 || p.x == 1) && (p.y == 0 || p.y == 1))
            corners |= 1u << ((p.x == 1) + 2 * (p.y == 1));
    }
    assert(fabs(area - 1) < 1e-6 && corners == 15);
}

static struct zml_simplify_result shrink(const struct zmsh_vec3 *p, uint32_t verts,
    const uint32_t *idx, uint32_t size, uint32_t target, uint32_t *out)
{
    struct zml_simplify_result r;
    assert(zml_simplify_scratch_size(verts, size) <= sizeof scratch);
    assert(zml_simplify(p, verts, idx, size, target, scratch, sizeof scratch,
                        out, SPHERE_INDICES, &r));
    assert(r.index_count / 3 <= target && r.index_count / 3 + 1 >= target);
    for (uint32_t i = 0; i < r.index_count; ++i) hash_word(out[i]);
    hash_float(r.max_qem_error);
    return r;
}

static void simplify_case(const struct zmsh_vec3 *p, uint32_t verts, const uint32_t *idx,
                          uint32_t size, bool sphere, const char *name)
{
    float error[2];
    for (unsigned level = 0; level < 2; ++level) {
        uint32_t target = (size / 3) >> (level + 1);
        struct zml_simplify_result r = shrink(p, verts, idx, size, target, lod_a);
        struct zml_simplify_result again = shrink(p, verts, idx, size, target, lod_b);
        assert(r.index_count == again.index_count && r.max_qem_error == again.max_qem_error);
        assert(!memcmp(lod_a, lod_b, r.index_count * sizeof *lod_a));
        check_faces(p, lod_a, r.index_count, sphere);
        if (sphere) check_closed(lod_a, r.index_count);
        else check_square(lod_a, r.index_count);
        error[level] = r.max_qem_error;
        printf("qem: %s %u -> %u triangles, error %.6f\n", name, size / 3,
               r.index_count / 3, r.max_qem_error);
    }
    assert(error[0] > 0 && error[1] >= error[0] && error[1] < 0.1f);
}

static void lod_chain(void)
{
    struct zml_lod_level level[4];
    uint32_t n;
    assert(zml_build_lod_chain(ball_pos, ball_verts, ball_idx, ball_size, 4, scratch,
        sizeof scratch, chain, 4 * SPHERE_INDICES, level, &n) && n == 4);
    assert(level[0].index_count == ball_size && level[0].error == 0);
    assert(!memcmp(chain, ball_idx, sizeof ball_idx));
    for (uint32_t i = 1; i < n; ++i) {
        assert(level[i].first_index == level[i-1].first_index + level[i-1].index_count);
        assert(level[i].index_count < level[i-1].index_count);
        assert(level[i].error >= level[i-1].error);
    }
    assert(!zml_build_lod_chain(ball_pos, ball_verts, ball_idx, ball_size, 9, scratch,
        sizeof scratch, chain, 4 * SPHERE_INDICES, level, &n) && !n);
}

static void bad_simplify(void)
{
    struct zml_simplify_result r;
    const uint32_t idx[] = {0,1,2, 0,0,3};
    size_t need = zml_simplify_scratch_size(4, 6);
    assert(need && !zml_simplify_scratch_size(4, 5) && !zml_simplify_scratch_size(0, 6));
    assert(!zml_simplify(quad, 4, idx, 6, 0, scratch, need - 1, lod_a, 6, &r));
    assert(!zml_simplify(quad, 4, idx, 6, 0, scratch + 1, need, lod_a, 6, &r));
    assert(!zml_simplify(quad, 4, idx, 6, 0, scratch, need, lod_a, 5, &r));
    assert(!zml_simplify(quad, 2, idx, 6, 0, scratch, need, lod_a, 6, &r));
    assert(!r.index_count);
    /* degenerate triangles are dropped; exact-size scratch suffices */
    assert(zml_simplify(quad, 4, idx, 6, 2, scratch, need, lod_a, 6, &r));
    assert(r.index_count == 3 && r.max_qem_error == 0);
}

/* Distinct indices with no area: collinear, coincident and below 1e-12. */
static void flat_simplify(void)
{
    const struct zmsh_vec3 p[] = {{0,0,0}, {1,0,0}, {0,1,0}, {2,0,0}, {1,0,0},
                                  {0.5f,1e-13f,0}};
    const uint32_t idx[] = {0,1,3, 0,1,2, 0,1,4, 0,1,5};
    struct zml_simplify_result r;
    uint32_t out[12];
    assert(zml_simplify(p, 6, idx, 12, 4, scratch, sizeof scratch, out, 12, &r));
    assert(r.index_count == 3 && !memcmp(out, idx + 3, 3 * sizeof *out));
}

#endif
