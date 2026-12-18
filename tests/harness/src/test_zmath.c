/* Copyright 2026 Rhett Creighton - Apache License 2.0 */
#include "../../../platform/modules/zmath/include/zmath/zmath.h"

#include <float.h>
#include <math.h>
#include <stdio.h>
#include <time.h>

static int expect(bool passed, const char *expression)
{
    if (!passed)
        fprintf(stderr, "zmath: failed: %s\n", expression);
    return !passed;
}

#define CHECK(expr) failures += expect((expr), #expr)

static bool near(float actual, float expected)
{
    return fabsf(actual - expected) <= 0.00001f * fmaxf(1, fabsf(expected));
}

static bool vec_near(struct zvec3 a, struct zvec3 b)
{
    return near(a.x, b.x) && near(a.y, b.y) && near(a.z, b.z);
}

static bool mat_near(struct zmat4 a, struct zmat4 b)
{
    for (size_t i = 0; i < 16; ++i) {
        if (!near(a.m[i], b.m[i]))
            return false;
    }
    return true;
}

static int case_scalars_and_vectors(void)
{
    int failures = 0;
    CHECK(!zmath_isfinite_f32(INFINITY));
    CHECK(zmath_clamp_f32(NAN, 2, -2) == -2);
    CHECK(zmath_safe_div_f32(3, 0) == 0);
    CHECK(zmath_safe_div_f32(FLT_MAX, 0.5f) == 0);
    CHECK(zmath_safe_div_f32(NAN, 1) == 0);
    CHECK(zmath_lerp_f32(-FLT_MAX, FLT_MAX, 0.5f) == 0);
    CHECK(zmath_lerp_f32(FLT_MAX, 1, 1) == 1);
    CHECK(zmath_smoothstep_f32(0, 2, 0.5f) == 0.15625f);
    CHECK(near(zmath_rad_to_deg(zmath_wrap_angle_rad(zmath_deg_to_rad(450))), 90));
    CHECK(zmath_vec2_cross((struct zvec2){1, 0}, (struct zvec2){0, 1}) == 1);
    struct zvec3 a = {3, 4, 0}, b = {0, 0, 1};
    CHECK(zmath_vec3_len(a) == 5);
    CHECK(vec_near(zmath_vec3_cross(a, b), (struct zvec3){4, -3, 0}));
    CHECK(vec_near(zmath_vec3_sub(zmath_vec3_add(a, b), b), a));
    struct zvec4 cross = zmath_vec4_cross((struct zvec4){1, 0, 0, 0},
                                          (struct zvec4){0, 1, 0, 0},
                                          (struct zvec4){0, 0, 1, 0});
    CHECK(cross.w == 1);
    CHECK(zmath_vec4_len_sq(cross) == 1);
    return failures;
}

static int case_safe_normalization(void)
{
    int failures = 0;
    CHECK(vec_near(zmath_vec3_normalize_safe((struct zvec3){0}), (struct zvec3){0}));
    CHECK(vec_near(zmath_vec3_normalize_safe((struct zvec3){1, NAN, 3}), (struct zvec3){0}));
    CHECK(vec_near(zmath_vec3_normalize_safe((struct zvec3){FLT_TRUE_MIN, 0, 0}),
                   (struct zvec3){1, 0, 0}));
    CHECK(near(zmath_vec3_len(zmath_vec3_normalize_safe((struct zvec3){FLT_MAX, FLT_MAX, 0})), 1));
    CHECK(zmath_vec4_len_sq(zmath_vec4_normalize_safe((struct zvec4){1, 2, 3, INFINITY})) == 0);
    struct zquat q = zmath_quat_normalize_safe((struct zquat){NAN, 0, 0, 0});
    CHECK(q.w == 1);
    CHECK(mat_near(zmath_quat_to_mat4(q), zmath_mat4_identity()));
    return failures;
}

static int case_rotations(void)
{
    int failures = 0;
    struct zvec3 x = {1, 0, 0}, y = {0, 1, 0}, z = {0, 0, 1};
    float angle = zmath_deg_to_rad(90);
    struct zquat q = zmath_quat_from_axis_angle(z, angle);
    struct zquat opposite = {-q.x, -q.y, -q.z, -q.w};
    CHECK(vec_near(zmath_quat_rotate_vec3(q, x), y));
    CHECK(vec_near(zmath_quat_rotate_vec3(zmath_quat_slerp(q, opposite, 0.5f), x), y));
    CHECK(vec_near(zmath_quat_rotate_vec3(zmath_quat_nlerp(q, opposite, 0.5f), x), y));
    struct zquat half = zmath_quat_slerp(zmath_quat_identity(), q, 0.5f);
    CHECK(vec_near(zmath_quat_rotate_vec3(half, x), (struct zvec3){sqrtf(0.5f), sqrtf(0.5f), 0}));
    CHECK(mat_near(zmath_quat_to_mat4(zmath_quat_mul(q, zmath_quat_conjugate(q))),
                   zmath_mat4_identity()));
    CHECK(vec_near(zmath_quat_rotate_vec3(zmath_quat_from_euler_xyz((struct zvec3){angle, angle, 0}), y), x));
    return failures;
}

static int case_matrices(void)
{
    int failures = 0;
    struct zquat q = zmath_quat_from_axis_angle((struct zvec3){0, 0, 1}, zmath_deg_to_rad(90));
    struct ztransform trs = {{2, -3, 4}, q, {2, -5, 0.25f}};
    struct zmat4 identity = zmath_mat4_identity();
    struct zmat4 a = zmath_mat4_from_transform(trs), inverse = identity;
    CHECK(mat_near(zmath_mat4_mul(a, identity), a));
    CHECK(mat_near(a, zmath_mat4_mul(zmath_mat4_translate(trs.pos),
                   zmath_mat4_mul(zmath_mat4_rotate_quat(q), zmath_mat4_scale(trs.scale)))));
    CHECK(vec_near(zmath_mat4_transform_point(a, (struct zvec3){1, 0, 0}), (struct zvec3){2, -1, 4}));
    CHECK(vec_near(zmath_mat4_transform_dir(a, (struct zvec3){1, 0, 0}), (struct zvec3){0, 2, 0}));
    CHECK(zmath_mat4_invert_affine(a, &inverse));
    CHECK(mat_near(zmath_mat4_mul(a, inverse), identity));
    CHECK(zmath_mat4_invert(a, &inverse));
    CHECK(mat_near(zmath_mat4_mul(inverse, a), identity));
    struct zmat4 singular = {{49, 49, 0, 0, 1, 1, 0, 0, 0, 0, 1, 0, 0, 0, 0, 1}};
    inverse = identity;
    CHECK(!zmath_mat4_invert_affine(singular, &inverse));
    CHECK(!zmath_mat4_invert(singular, &inverse));
    CHECK(mat_near(inverse, identity));
    struct zmat4 shear = zmath_mat4_translate((struct zvec3){1e20f, 0, 0});
    shear.m[4] = 1e20f;
    CHECK(zmath_mat4_invert(shear, &inverse));
    CHECK(mat_near(zmath_mat4_mul(shear, inverse), identity));
    return failures;
}

static int case_projection(void)
{
    int failures = 0;
    struct zvec3 eye = {3, 4, 5};
    struct zmat4 view = zmath_mat4_look_at(eye, (struct zvec3){3, 4, 4}, (struct zvec3){0, 1, 0});
    CHECK(vec_near(zmath_mat4_transform_point(view, eye), (struct zvec3){0}));
    CHECK(vec_near(zmath_mat4_transform_point(view, (struct zvec3){3, 4, 4}), (struct zvec3){0, 0, -1}));
    struct zmat4 p = zmath_mat4_perspective(zmath_deg_to_rad(90), 2, 1, 10);
    CHECK(vec_near(zmath_mat4_transform_point(p, (struct zvec3){2, 1, -1}), (struct zvec3){1, 1, -1}));
    CHECK(vec_near(zmath_mat4_transform_point(p, (struct zvec3){0, 0, -10}), (struct zvec3){0, 0, 1}));
    struct zmat4 vp = zmath_mat4_mul(p, view), inverse = zmath_mat4_identity();
    CHECK(!zmath_mat4_invert_affine(vp, &inverse));
    CHECK(zmath_mat4_invert(vp, &inverse));
    CHECK(mat_near(zmath_mat4_mul(vp, inverse), zmath_mat4_identity()));
    struct zmat4 ortho = zmath_mat4_orthographic(-2, 6, -1, 3, 1, 9);
    CHECK(vec_near(zmath_mat4_transform_point(ortho, (struct zvec3){6, -1, -9}),
                   (struct zvec3){1, -1, 1}));
    return failures;
}

static int case_ray_box(void)
{
    int failures = 0;
    const struct zvec3 points[] = {{1, 1, 1}, {-1, -1, -1}, {NAN, 99, 99}};
    struct zaabb box = zmath_aabb_from_points(points, 3);
    CHECK(zmath_aabb_contains_point(box, (struct zvec3){1, 1, 1}));
    CHECK(!zmath_aabb_contains_point(box, (struct zvec3){1, 1, 2}));
    CHECK(!zmath_aabb_intersects(box, zmath_aabb_from_points(NULL, 0)));
    CHECK(zmath_aabb_intersects(box, (struct zaabb){{1, 0, 0}, {2, 1, 1}}));
    float t = -1;
    CHECK(zmath_ray_intersect_aabb((struct zray){{-3, 0, 0}, {2, 0, 0}}, box, &t));
    CHECK(t == 1);
    CHECK(zmath_ray_intersect_aabb((struct zray){{-2, 0, 1}, {1, 1, 0}}, box, &t));
    CHECK(t == 1);
    CHECK(!zmath_ray_intersect_aabb((struct zray){{-3, 2, 0}, {1, 0, 0}}, box, &t));
    CHECK(!zmath_ray_intersect_aabb((struct zray){{3, 0, 0}, {1, 0, 0}}, box, &t));
    CHECK(t == 1);
    CHECK(zmath_ray_intersect_aabb((struct zray){{0}, {0, -1, 0}}, box, &t));
    CHECK(t == 0);
    return failures;
}

static int case_ray_sphere_and_plane(void)
{
    int failures = 0;
    struct zsphere sphere = {{0}, 1};
    CHECK(zmath_sphere_intersects(sphere, (struct zsphere){{2, 0, 0}, 1}));
    CHECK(!zmath_sphere_intersects(sphere, (struct zsphere){{2, 0, 0}, -1}));
    float t = -1;
    CHECK(zmath_ray_intersect_sphere((struct zray){{-3, 0, 0}, {2, 0, 0}}, sphere, &t));
    CHECK(t == 1);
    CHECK(zmath_ray_intersect_sphere((struct zray){{-3, 1, 0}, {1, 0, 0}}, sphere, &t));
    CHECK(t == 3);
    CHECK(!zmath_ray_intersect_sphere((struct zray){{-3, 2, 0}, {1, 0, 0}}, sphere, &t));
    CHECK(!zmath_ray_intersect_sphere((struct zray){{3, 0, 0}, {1, 0, 0}}, sphere, &t));
    CHECK(!zmath_ray_intersect_sphere((struct zray){{1, 0x1p-30f, 0}, {1, 0, 0}}, sphere, &t));
    CHECK(!zmath_ray_intersect_sphere((struct zray){{1, 0x1p-30f, 0}, {0, 0, 1}}, sphere, &t));
    CHECK(t == 3);
    CHECK(zmath_ray_intersect_sphere((struct zray){{0}, {2, 0, 0}}, sphere, &t));
    CHECK(t == 0.5f);
    struct zplane plane = {{0, 2, 0}, -4};
    CHECK(zmath_ray_intersect_plane((struct zray){{0, 3, 0}, {0, -2, 0}}, plane, &t));
    CHECK(t == 0.5f);
    CHECK(!zmath_ray_intersect_plane((struct zray){{0, 2, 0}, {1, 0, 0}}, plane, NULL));
    return failures;
}

enum { POINT_COUNT = 100000 };

static void report_batch(const char *op, clock_t start, clock_t end)
{
    if (start == (clock_t)-1 || end == (clock_t)-1 || end < start) {
        printf("zmath %s: CPU clock unavailable\n", op);
        return;
    }
    double us = ((double)end - (double)start) * 1000000.0 / CLOCKS_PER_SEC;
    printf("zmath %s: %d points, %.3f CPU us, %.3f Mpoint/s\n",
           op, POINT_COUNT, us, us > 0 ? POINT_COUNT / us : 0);
}

static int case_batch(void)
{
    static struct zvec3 a[POINT_COUNT], b[POINT_COUNT], out[POINT_COUNT];
    int failures = 0;
    for (size_t i = 0; i < POINT_COUNT; ++i) {
        a[i] = (struct zvec3){(float)(i % 41) / 8, (float)(i % 31) / 8, -(float)(i % 29)};
        b[i] = (struct zvec3){(float)(i % 17), -(float)(i % 13), (float)(i % 7)};
    }
    clock_t start = clock();
    zmath_vec3_add_batch(out, a, b, POINT_COUNT);
    report_batch("add", start, clock());
    for (size_t i = 0; i < POINT_COUNT; ++i) {
        if (!vec_near(out[i], zmath_vec3_add(a[i], b[i])))
            return expect(false, "100k add batch equals scalar");
    }
    struct zmat4 p = zmath_mat4_perspective(1, 1.5f, 0.5f, 80);
    p.m[4] = 0.25f;
    p.m[8] = 0.125f;
    p.m[13] = -1;
    start = clock();
    zmath_mat4_transform_points_batch(out, p, a, POINT_COUNT);
    report_batch("transform", start, clock());
    for (size_t i = 0; i < POINT_COUNT; ++i) {
        if (!vec_near(out[i], zmath_mat4_transform_point(p, a[i])))
            return expect(false, "100k transform batch equals scalar");
    }
    struct zvec3 head = zmath_vec3_add(a[1], b[1]);
    struct zvec3 tail = zmath_vec3_add(a[18], b[18]);
    zmath_vec3_add_batch(a, a, b, 19);
    CHECK(vec_near(a[1], head));
    CHECK(vec_near(a[18], tail));
    head = zmath_mat4_transform_point(p, a[1]);
    tail = zmath_mat4_transform_point(p, a[18]);
    zmath_mat4_transform_points_batch(a, p, a, 19);
    CHECK(vec_near(a[1], head));
    CHECK(vec_near(a[18], tail));
    zmath_vec3_add_batch(NULL, NULL, NULL, 0);
    zmath_mat4_transform_points_batch(NULL, p, NULL, 0);
    return failures;
}

int test_zmath(void)
{
    int failures = case_scalars_and_vectors();
    failures += case_safe_normalization();
    failures += case_rotations();
    failures += case_matrices();
    failures += case_projection();
    failures += case_ray_box();
    failures += case_ray_sphere_and_plane();
    failures += case_batch();
    return failures;
}
