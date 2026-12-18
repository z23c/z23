/* SPDX-License-Identifier: Apache-2.0 */
static void test_degenerate(void)
{
    struct zcol_contact c;
    struct zcol_aabb inner = make_box(-1.f, -1.f, -1.f, 1.f, 1.f, 1.f);
    struct zcol_aabb flat = make_box(0.f, 0.f, 0.f, 0.f, 1.f, 1.f);
    struct zcol_aabb bad = make_box(0.f, 0.f, 0.f, 1.f, 1.f, 1.f);
    struct zcol_obb oa = obb_id(vec(0.f, 0.f, 0.f), 0.f, 1.f, 1.f);
    struct zcol_obb ob = obb_id(vec(0.f, 0.f, 0.f), 1.f, 1.f, 1.f);
    struct zcol_vec3 cloud[8], plane[4], one;
    struct zcol_hull ha, hb;

    expect(!zcol_aabb_test(flat, bad, &c) && zero_contact(c), "aabb flat");
    bad.max.y = INFINITY;
    expect(!zcol_aabb_test(inner, bad, &c) && zero_contact(c), "aabb inf");
    expect(!zcol_sat_obb(&oa, &ob, &c) && zero_contact(c), "obb zero half");
    sphere_cloud(cloud, 8, 1.f);
    one = vec(0.f, 0.f, 0.f);
    ha.verts = &one;
    ha.count = 1;
    hb.verts = cloud;
    hb.count = 8;
    expect(!zcol_gjk_overlap(&ha, &hb), "hull point overlap");
    expect(!zcol_gjk_epa(&ha, &hb, &c) && zero_contact(c), "hull point epa");
    plane[0] = vec(0.f, 0.f, 0.f);
    plane[1] = vec(1.f, 0.f, 0.f);
    plane[2] = vec(0.f, 1.f, 0.f);
    plane[3] = vec(1.f, 1.f, 0.f);
    ha.verts = plane;
    ha.count = 4;
    expect(!zcol_gjk_overlap(&ha, &hb), "hull flat overlap");
    expect(!zcol_gjk_epa(&ha, &hb, &c) && zero_contact(c), "hull flat epa");
}

static void test_huge_sphere(void)
{
    struct zcol_contact c;
    struct zcol_sphere sa = sph(0.f, 0.f, 0.f, 1e20f);
    struct zcol_sphere sb = sph(3e20f, 0.f, 0.f, 1e20f);

    expect(!zcol_sphere_test(sa, sb, &c) && zero_contact(c), "sphere huge");
}

/* Crossing million-unit capsules. The separating normal has to move B
 * clear; a residual along the segment leaves the crossing in contact. */
static void test_million_cross_sep(void)
{
    struct zcol_contact c, c2;
    struct zcol_capsule ca = cap(0.f, -0.4f, 0.f, 1000000.f, 0.4f, 0.f, 0.1f);
    struct zcol_capsule cb = cap(0.f, 0.4f, 0.f, 1000000.f, -0.4f, 0.f, 0.1f);
    float d;

    expect(zcol_capsule_test(ca, cb, &c), "million cross hit");
    d = c.depth - 0.2f;
    if (d < 0.f)
        d = -d;
    expect(d < 1e-4f && unit_n(c.normal), "million cross depth");
    move_cap(&cb, c.normal, c.depth + 0.002f);
    expect(!zcol_capsule_test(ca, cb, &c2) && zero_contact(c2), "million cross sep");
}

static void test_range_contacts(void)
{
    struct zcol_contact c;
    struct zcol_aabb full = make_box(-FLT_MAX, -FLT_MAX, -FLT_MAX,
                                     FLT_MAX, FLT_MAX, FLT_MAX);
    struct zcol_aabb hi = make_box(FLT_MAX * 0.5f, FLT_MAX * 0.5f, FLT_MAX * 0.5f,
                                   FLT_MAX, FLT_MAX, FLT_MAX);
    struct zcol_sphere sa = sph(0.f, 0.f, 0.f, FLT_MAX);
    struct zcol_sphere sb = sa;

    expect(!zcol_aabb_test(full, full, &c) && zero_contact(c), "aabb fltmax");
    expect(zcol_aabb_test(hi, hi, &c), "aabb high hit");
    expect(isfinite(c.depth) && isfinite(c.point.x) && isfinite(c.point.y) &&
           isfinite(c.point.z) && isfinite(c.normal.x), "aabb high finite");
    expect(!zcol_sphere_test(sa, sb, &c) && zero_contact(c), "sphere fltmax");
}

static void test_obb_float_gap(void)
{
    struct zcol_contact c;
    struct zcol_obb a = obb_id(vec(1e8f, 0.f, 0.f), 5e7f, 1.f, 1.f);
    struct zcol_obb b = obb_id(vec(-1.f, 0.f, 0.f), 5e7f, 1.f, 1.f);

    expect(!zcol_sat_obb(&a, &b, &c) && zero_contact(c), "obb 1e8 gap");
}

static void test_tiny_cubes(void)
{
    struct zcol_contact c;
    struct zcol_vec3 a[8], b[8];
    struct zcol_hull ha, hb;
    const float h = 1e-7f;
    const float sep = 7e-7f;

    cube_at(a, 0.f, 0.f, 0.f, h);
    cube_at(b, sep, 0.f, 0.f, h);
    ha.verts = a;
    ha.count = 8;
    hb.verts = b;
    hb.count = 8;
    expect(!zcol_gjk_overlap(&ha, &hb), "tiny cube gjk");
    expect(!zcol_gjk_epa(&ha, &hb, &c) && zero_contact(c), "tiny cube epa");
}

static void test_ccd_face_slop(void)
{
    struct zcol_sweep w;
    struct zcol_sphere s = sph(2.f, 1.00005f, 0.f, 1e-6f);
    struct zcol_vec3 delta = vec(-2.f, 0.f, 0.f);
    struct zcol_aabb box = make_box(-1.f, -1.f, -1.f, 1.f, 1.f, 1.f);

    expect(!zcol_sweep_sphere_aabb(s, delta, box, &w) && zero_sweep(w),
           "ccd face slop");
}

/* Y and Z span ±FLT_MAX, so those penetrations do not fit in float.
 * The X overlap does, and its contact point must be finite. */
static void test_aabb_wide_finite(void)
{
    struct zcol_contact c;
    struct zcol_aabb a = make_box(-1.f, -FLT_MAX, -FLT_MAX, 1.f, FLT_MAX, FLT_MAX);
    struct zcol_aabb b = make_box(0.f, -FLT_MAX, -FLT_MAX, 2.f, FLT_MAX, FLT_MAX);

    c.normal.x = 4.f;
    expect(zcol_aabb_test(a, b, &c), "aabb wide hit");
    expect(c.depth > 0.f && c.depth <= 1.f, "aabb wide depth");
    expect(isfinite(c.depth) && isfinite(c.point.x) && isfinite(c.point.y) &&
           isfinite(c.point.z) && isfinite(c.normal.x) && isfinite(c.normal.y) &&
           isfinite(c.normal.z), "aabb wide finite");
}

/* Depth is 2*FLT_MAX and the surface point is past FLT_MAX. Either one
 * must fail closed with a fully zero contact, including the normal. */
static void test_sphere_point_overflow(void)
{
    struct zcol_contact c;
    struct zcol_sphere deep_a = sph(-1.f, 0.f, 0.f, FLT_MAX);
    struct zcol_sphere deep_b = sph(0.f, 0.f, 0.f, FLT_MAX);
    struct zcol_sphere a = sph(FLT_MAX * 0.9f, 0.f, 0.f, FLT_MAX * 0.5f);
    struct zcol_sphere b = sph(FLT_MAX * 0.5f, 0.f, 0.f, FLT_MAX * 0.6f);

    c.normal.x = 4.f;
    expect(!zcol_sphere_test(deep_a, deep_b, &c) && zero_contact(c),
           "sphere depth overflow");
    c.normal.x = 4.f;
    expect(!zcol_sphere_test(a, b, &c) && zero_contact(c), "sphere point overflow");
}

static void test_capsule_fltmax_depth(void)
{
    struct zcol_contact c;
    struct zcol_capsule a = cap(0.f, 0.f, 0.f, 1.f, 0.f, 0.f, FLT_MAX);
    struct zcol_capsule b = cap(0.f, 0.f, 0.f, 1.f, 0.f, 0.f, FLT_MAX);

    c.normal.x = 4.f;
    c.depth = 4.f;
    expect(!zcol_capsule_test(a, b, &c) && zero_contact(c), "cap fltmax depth");
}

/* 1.000004 - 1e-6 = 1.000003, which is outside the unit box. */
static void test_ccd_exact_face(void)
{
    struct zcol_sweep w;
    struct zcol_sphere s = sph(2.f, 1.000004f, 0.f, 1e-6f);
    struct zcol_vec3 delta = vec(-2.f, 0.f, 0.f);
    struct zcol_aabb box = make_box(-1.f, -1.f, -1.f, 1.f, 1.f, 1.f);

    w.normal.y = 4.f;
    expect(!zcol_sweep_sphere_aabb(s, delta, box, &w) && zero_sweep(w),
           "ccd y 1.000004");
}

static void test_defects(void)
{
    test_contain();
    test_coli_sep();
    test_slender();
    test_epa_cap();
    test_ccd_miss();
    test_long_collinear();
    test_long_parallel();
    test_cross_capsules();
    test_cross_scale();
    test_cross_tiny();
    test_near_parallel_cross();
    test_diag_far();
    test_ccd_far();
    test_coplanar_hull();
    test_degenerate();
    test_huge_sphere();
    test_million_cross_sep();
    test_range_contacts();
    test_obb_float_gap();
    test_tiny_cubes();
    test_ccd_face_slop();
    test_aabb_wide_finite();
    test_sphere_point_overflow();
    test_capsule_fltmax_depth();
    test_ccd_exact_face();
}
