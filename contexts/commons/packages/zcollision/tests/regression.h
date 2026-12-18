/* SPDX-License-Identifier: Apache-2.0 */
static void sphere_cloud(struct zcol_vec3 *v, int n, float r)
{
    int i;
    const float ga = 2.39996314f;
    for (i = 0; i < n; i++) {
        float y = 1.f - (2.f * (float)i + 1.f) / (float)n;
        float ring = sqrtf(1.f - y * y);
        float th = ga * (float)i;
        v[i] = vec(r * ring * cosf(th), r * y, r * ring * sinf(th));
    }
}

static void test_contain(void)
{
    struct zcol_contact c, c2;
    struct zcol_aabb inner = make_box(-1.f, -1.f, -1.f, 1.f, 1.f, 1.f);
    struct zcol_aabb outer = make_box(-5.f, -5.f, -5.f, 5.f, 5.f, 5.f);
    struct zcol_aabb moved;

    expect(zcol_aabb_test(inner, outer, &c), "contain hit");
    expect(near(c.depth, 6.f) && unit_n(c.normal), "contain depth");
    moved = inner;
    move_box(&moved, c.normal, c.depth);
    expect(zcol_aabb_test(moved, outer, &c2) && near(c2.depth, 0.f), "contain sep");
}

static void test_coli_sep(void)
{
    struct zcol_contact c, c2;
    struct zcol_capsule ca = cap(0.f, 0.f, 0.f, 2.f, 0.f, 0.f, 0.5f);
    struct zcol_capsule cb = cap(1.f, 0.f, 0.f, 3.f, 0.f, 0.f, 0.25f);

    expect(zcol_capsule_test(ca, cb, &c), "coli hit");
    expect(near(c.normal.x, 0.f) && unit_n(c.normal), "coli perp");
    move_cap(&ca, c.normal, c.depth);
    expect(zcol_capsule_test(ca, cb, &c2) && near(c2.depth, 0.f), "coli sep");
}

static void slender_center(struct zcol_obb *ob)
{
    double crx = 0.0;
    double cry = -(double)ob->axes[0].z;
    double crz = (double)ob->axes[0].y;
    double cl2 = crx * crx + cry * cry + crz * crz;
    double inv = 1.0 / sqrt(cl2);
    double ra = 0.0;
    double rb = 0.0;
    int k;

    crx *= inv;
    cry *= inv;
    crz *= inv;
    for (k = 0; k < 3; k++) {
        double ax = k == 0 ? 1.0 : 0.0;
        double ay = k == 1 ? 1.0 : 0.0;
        double az = k == 2 ? 1.0 : 0.0;
        double bx = ob->axes[k].x;
        double by = ob->axes[k].y;
        double bz = ob->axes[k].z;
        double ad = fabs(ax * crx + ay * cry + az * crz);
        double bd = fabs(bx * crx + by * cry + bz * crz);
        double hx = k == 0 ? 1e6 : 1.0;
        ra += ad * hx;
        rb += bd * hx;
    }
    {
        double dist = ra + rb + 0.02;
        ob->center = vec((float)(-crx * dist), (float)(-cry * dist),
                         (float)(-crz * dist));
    }
}

static void test_slender(void)
{
    struct zcol_contact c;
    struct zcol_obb oa = obb_id(vec(0.f, 0.f, 0.f), 1e6f, 1.f, 1.f);
    struct zcol_obb ob = obb_id(vec(0.f, 0.f, 0.f), 1e6f, 1.f, 1.f);
    double yaw = 1e-6;
    double pitch = 1e-6;
    double cy = cos(yaw);
    double sy = sin(yaw);
    double cp = cos(pitch);
    double sp = sin(pitch);

    ob.axes[0] = vec((float)(cp * cy), (float)(cp * sy), (float)sp);
    ob.axes[1] = vec((float)(-sy), (float)cy, 0.f);
    ob.axes[2] = vec((float)(-sp * cy), (float)(-sp * sy), (float)cp);
    slender_center(&ob);
    expect(!zcol_sat_obb(&oa, &ob, &c) && zero_contact(c), "slender sep");
}

static void test_epa_cap(void)
{
    struct zcol_contact c;
    struct zcol_vec3 cloud[128];
    struct zcol_hull ha, hb;

    sphere_cloud(cloud, 128, 1.f);
    ha.verts = cloud;
    ha.count = 128;
    hb = ha;
    if (zcol_gjk_epa(&ha, &hb, &c)) {
        struct zcol_vec3 shifted[128];
        struct zcol_hull mv;
        shift_hull(shifted, cloud, 128, c.normal, c.depth + 2e-3f);
        mv.verts = shifted;
        mv.count = 128;
        expect(!zcol_gjk_overlap(&mv, &hb), "epa 128 sep");
    } else {
        expect(zero_contact(c), "epa 128 false");
    }
}

static void test_ccd_miss(void)
{
    struct zcol_sweep w;
    struct zcol_sphere sa = sph(1.001f, 1.1f, 0.f, 0.05f);
    struct zcol_vec3 delta = vec(-0.002f, 0.f, 0.f);
    struct zcol_aabb box = make_box(-1.f, -1.f, -1.f, 1.f, 1.f, 1.f);

    expect(!zcol_sweep_sphere_aabb(sa, delta, box, &w) && zero_sweep(w),
           "ccd near miss");
}

static void test_long_collinear(void)
{
    struct zcol_contact c, c2;
    struct zcol_capsule ca = cap(0.f, 0.f, 0.f, 13.f, 0.f, 0.f, 0.5f);
    struct zcol_capsule cb = cap(7.f, 0.f, 0.f, 14.f, 0.f, 0.f, 0.25f);

    expect(zcol_capsule_test(ca, cb, &c), "long coli hit");
    expect(unit_n(c.normal) && fabsf(c.normal.x) < 1e-3f, "long coli perp");
    expect(fabsf(c.normal.y) > 0.5f || fabsf(c.normal.z) > 0.5f, "long coli axis");
    move_cap(&ca, c.normal, c.depth);
    expect(zcol_capsule_test(ca, cb, &c2) && near(c2.depth, 0.f), "long coli sep");
}

static void test_long_parallel(void)
{
    struct zcol_contact c, c2;
    struct zcol_capsule ca = cap(0.f, 0.f, 0.f, 1000000.f, 0.f, 0.f, 0.5f);
    struct zcol_capsule cb = cap(7.f, 0.f, 0.5f, 14.f, 0.f, 0.5f, 0.25f);

    expect(zcol_capsule_test(ca, cb, &c), "long par hit");
    expect(vnear(c.normal, 0.f, 0.f, -1.f) && near(c.depth, 0.25f), "long par n");
    move_cap(&ca, c.normal, c.depth);
    expect(zcol_capsule_test(ca, cb, &c2) && near(c2.depth, 0.f), "long par sep");
}

static void test_cross_capsules(void)
{
    struct zcol_contact c, c2;
    struct zcol_capsule ca = cap(0.f, 0.f, 0.f, 13.f, 0.f, 0.f, 0.5f);
    struct zcol_capsule cb = cap(7.f, 0.f, -2.f, 7.f, 0.f, 2.f, 0.25f);
    float ay;

    expect(zcol_capsule_test(ca, cb, &c), "cross hit");
    ay = c.normal.y < 0.f ? -c.normal.y : c.normal.y;
    expect(near(c.normal.x, 0.f) && near(ay, 1.f) && near(c.normal.z, 0.f),
           "cross n");
    expect(near(c.depth, 0.75f), "cross depth");
    move_cap(&ca, c.normal, c.depth);
    expect(zcol_capsule_test(ca, cb, &c2) && near(c2.depth, 0.f), "cross sep");
}

/* Same perpendicular cross as test_cross_capsules, scaled by 0.001.
 * An absolute segment determinant epsilon reports a miss. */
static void test_cross_scale(void)
{
    struct zcol_contact c;
    struct zcol_capsule ca = cap(0.f, 0.f, 0.f, 0.013f, 0.f, 0.f, 0.0005f);
    struct zcol_capsule cb = cap(0.007f, 0.f, -0.002f, 0.007f, 0.f, 0.002f, 0.00025f);
    float d;

    expect(zcol_capsule_test(ca, cb, &c), "cross scale hit");
    d = c.depth - 0.00075f;
    if (d < 0.f)
        d = -d;
    expect(d < 1e-7f, "cross scale depth");
}

/* Same perpendicular cross scaled by 1e-5. A 1e-8 length^2 cutoff
 * classifies the short segment as a point and misses. */
static void test_cross_tiny(void)
{
    struct zcol_contact c;
    const float s = 0.00001f;
    struct zcol_capsule ca = cap(0.f, 0.f, 0.f, 13.f * s, 0.f, 0.f, 0.5f * s);
    struct zcol_capsule cb = cap(7.f * s, 0.f, -2.f * s, 7.f * s, 0.f, 2.f * s, 0.25f * s);
    float d;

    expect(zcol_capsule_test(ca, cb, &c), "cross tiny hit");
    d = c.depth - 0.0000075f;
    if (d < 0.f)
        d = -d;
    expect(d < 1e-9f, "cross tiny depth");
}

/* Million-unit segments that cross with opposing Y offsets of 0.4.
 * A near-parallel fallback that pins s = 0 reports a miss. Depth is
 * the sum of the 0.1 radii. */
static void test_near_parallel_cross(void)
{
    struct zcol_contact c;
    struct zcol_capsule ca = cap(0.f, -0.4f, 0.f, 1000000.f, 0.4f, 0.f, 0.1f);
    struct zcol_capsule cb = cap(0.f, 0.4f, 0.f, 1000000.f, -0.4f, 0.f, 0.1f);
    float d;

    expect(zcol_capsule_test(ca, cb, &c), "near par cross hit");
    d = c.depth - 0.2f;
    if (d < 0.f)
        d = -d;
    expect(d < 1e-4f, "near par cross depth");
}

/* Parallel diagonals near 1e6 with an X-only offset of 0.3. The separation
 * is real in double and lost if each closest point is rounded to float
 * before the difference. */
static void test_diag_far(void)
{
    struct zcol_contact c;
    const float o = 1000000.f;
    struct zcol_capsule ca = cap(o, o, o, o + 4.f, o + 4.f, o + 4.f, 0.5f);
    struct zcol_capsule cb = cap(o + 0.3f, o, o, o + 4.3f, o + 4.f, o + 4.f, 0.5f);
    float len, err;

    expect(zcol_capsule_test(ca, cb, &c), "diag far hit");
    len = sqrtf(c.normal.x * c.normal.x + c.normal.y * c.normal.y +
                c.normal.z * c.normal.z);
    err = len - 1.f;
    if (err < 0.f)
        err = -err;
    expect(err < 1e-5f, "diag far unit");
}

static void test_ccd_far(void)
{
    struct zcol_sweep w;
    struct zcol_sphere sa = sph(513.f, 1.1f, 0.f, 0.05f);
    struct zcol_vec3 delta = vec(-1024.f, 0.f, 0.f);
    struct zcol_aabb box = make_box(-1.f, -1.f, -1.f, 1.f, 1.f, 1.f);

    expect(!zcol_sweep_sphere_aabb(sa, delta, box, &w) && zero_sweep(w),
           "ccd far miss");
}

static void test_coplanar_hull(void)
{
    struct zcol_contact c;
    struct zcol_vec3 plane[4], cube[8];
    struct zcol_hull flat, solid;

    plane[0] = vec(0.f, 0.f, 0.f);
    plane[1] = vec(1000001.f, 2000003.f, 3000004.f);
    plane[2] = vec(-3000007.f, 1000001.f, -2000006.f);
    plane[3] = vec(2000004.f, -1000003.f, 1000001.f);
    cube_at(cube, 0.f, 0.f, 0.f, 1.f);
    flat.verts = plane;
    flat.count = 4;
    solid.verts = cube;
    solid.count = 8;
    expect(!zcol_gjk_overlap(&flat, &solid), "hull scale flat overlap");
    expect(!zcol_gjk_epa(&flat, &solid, &c) && zero_contact(c), "hull scale flat epa");
}
