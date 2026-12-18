/* SPDX-License-Identifier: Apache-2.0 */
static void test_aabb(void)
{
    struct zcol_contact c;
    struct zcol_aabb a = make_box(0.f, 0.f, 0.f, 2.f, 2.f, 2.f);
    struct zcol_aabb b = make_box(1.f, 0.f, 0.f, 3.f, 2.f, 2.f);
    struct zcol_aabb sep = make_box(5.f, 0.f, 0.f, 6.f, 1.f, 1.f);
    struct zcol_aabb touch = make_box(2.f, 0.f, 0.f, 3.f, 2.f, 2.f);
    struct zcol_aabb bad = make_box(1.f, 0.f, 0.f, 0.f, 1.f, 1.f);
    struct zcol_aabb nanb = make_box(0.f, 0.f, 0.f, 1.f, 1.f, 1.f);

    expect(zcol_aabb_test(a, sep, &c) == false, "aabb separate");
    expect(zero_contact(c), "aabb separate zero");
    expect(zcol_aabb_test(a, b, &c), "aabb overlap");
    expect(c.hit && near(c.depth, 1.f) && vnear(c.normal, -1.f, 0.f, 0.f),
           "aabb mtv");
    expect(zcol_aabb_test(a, touch, &c), "aabb touch");
    expect(near(c.depth, 0.f) && vnear(c.normal, -1.f, 0.f, 0.f), "aabb touch n");
    expect(zcol_aabb_test(a, a, &c), "aabb coincident");
    expect(near(c.depth, 2.f) && vnear(c.normal, 1.f, 0.f, 0.f), "aabb coin n");
    expect(!zcol_aabb_test(a, bad, &c) && zero_contact(c), "aabb inverted");
    nanb.max.x = nanf("");
    expect(!zcol_aabb_test(a, nanb, &c) && zero_contact(c), "aabb nan");
    expect(!zcol_aabb_test(a, b, NULL), "aabb null");
}

static void test_sphere(void)
{
    struct zcol_contact c;
    struct zcol_sphere a, b;

    a.center = vec(0.f, 0.f, 0.f);
    a.radius = 1.f;
    b.center = vec(3.f, 0.f, 0.f);
    b.radius = 1.f;
    expect(!zcol_sphere_test(a, b, &c) && zero_contact(c), "sphere sep");
    b.center = vec(2.f, 0.f, 0.f);
    expect(zcol_sphere_test(a, b, &c), "sphere touch");
    expect(near(c.depth, 0.f) && vnear(c.normal, -1.f, 0.f, 0.f), "sphere touch n");
    b.center = vec(1.f, 0.f, 0.f);
    expect(zcol_sphere_test(a, b, &c) && near(c.depth, 1.f), "sphere deep");
    expect(vnear(c.normal, -1.f, 0.f, 0.f), "sphere deep n");
    b.center = a.center;
    b.radius = 1.5f;
    expect(zcol_sphere_test(a, b, &c), "sphere coin");
    expect(vnear(c.normal, 1.f, 0.f, 0.f) && near(c.depth, 2.5f), "sphere coin n");
    b.radius = -0.1f;
    expect(!zcol_sphere_test(a, b, &c) && zero_contact(c), "sphere neg");
    b.radius = nanf("");
    expect(!zcol_sphere_test(a, b, &c) && zero_contact(c), "sphere nan r");
    b.radius = 1.f;
    b.center.x = INFINITY;
    expect(!zcol_sphere_test(a, b, &c) && zero_contact(c), "sphere inf");
}

static struct zcol_capsule cap(float ax, float ay, float az,
                              float bx, float by, float bz, float r)
{
    struct zcol_capsule c;
    c.a = vec(ax, ay, az);
    c.b = vec(bx, by, bz);
    c.radius = r;
    return c;
}

static void test_capsule(void)
{
    struct zcol_contact c;
    struct zcol_capsule a = cap(0.f, 0.f, 0.f, 2.f, 0.f, 0.f, 0.5f);
    struct zcol_capsule b = cap(0.f, 2.f, 0.f, 2.f, 2.f, 0.f, 0.5f);
    struct zcol_capsule p = cap(1.f, 0.f, 0.f, 1.f, 0.f, 0.f, 0.25f);
    struct zcol_capsule col = cap(1.f, 0.f, 0.f, 3.f, 0.f, 0.f, 0.25f);

    expect(!zcol_capsule_test(a, b, &c) && zero_contact(c), "cap parallel sep");
    b = cap(0.f, 0.8f, 0.f, 2.f, 0.8f, 0.f, 0.5f);
    expect(zcol_capsule_test(a, b, &c), "cap parallel hit");
    expect(near(c.depth, 0.2f) && vnear(c.normal, 0.f, -1.f, 0.f), "cap par n");
    expect(zcol_capsule_test(a, col, &c), "cap collinear");
    expect(near(c.depth, 0.75f) && near(c.normal.x, 0.f) && unit_n(c.normal),
           "cap coli n");
    expect(zcol_capsule_test(a, p, &c), "cap point");
    expect(near(c.depth, 0.75f), "cap point depth");
    b = cap(0.f, 3.f, 0.f, 0.f, 4.f, 0.f, 0.2f);
    expect(!zcol_capsule_test(a, b, &c), "cap far");
    b.radius = -1.f;
    expect(!zcol_capsule_test(a, b, &c) && zero_contact(c), "cap neg");
    b = cap(0.f, 0.f, 0.f, 1.f, 0.f, 0.f, 0.2f);
    b.a.y = nanf("");
    expect(!zcol_capsule_test(a, b, &c) && zero_contact(c), "cap nan");
}

static struct zcol_obb obb_id(struct zcol_vec3 c, float hx, float hy, float hz)
{
    struct zcol_obb o;
    o.center = c;
    o.axes[0] = vec(1.f, 0.f, 0.f);
    o.axes[1] = vec(0.f, 1.f, 0.f);
    o.axes[2] = vec(0.f, 0.f, 1.f);
    o.half_extents = vec(hx, hy, hz);
    return o;
}

static void test_obb(void)
{
    struct zcol_contact c;
    struct zcol_obb a = obb_id(vec(0.f, 0.f, 0.f), 1.f, 1.f, 1.f);
    struct zcol_obb b = obb_id(vec(3.f, 0.f, 0.f), 1.f, 1.f, 1.f);
    struct zcol_obb d = obb_id(vec(1.5f, 0.f, 0.f), 1.f, 1.f, 1.f);
    struct zcol_obb rot;
    struct zcol_vec3 n;

    expect(!zcol_sat_obb(&a, &b, &c) && zero_contact(c), "obb sep");
    expect(zcol_sat_obb(&a, &d, &c), "obb face");
    expect(near(c.depth, 0.5f) && vnear(c.normal, -1.f, 0.f, 0.f), "obb face n");
    expect(zcol_sat_obb(&a, &a, &c), "obb coin");
    expect(near(c.depth, 2.f) && vnear(c.normal, 1.f, 0.f, 0.f), "obb coin n");
    rot.center = vec(0.4f, 0.5f, 0.2f);
    rot.axes[0] = vec(0.95979506f, 0.21756786f, -0.17736295f);
    rot.axes[1] = vec(-0.17736295f, 0.95979506f, 0.21756786f);
    rot.axes[2] = vec(0.21756786f, -0.17736294f, 0.95979503f);
    rot.half_extents = vec(1.5f, 0.3f, 0.3f);
    a = obb_id(vec(0.f, 0.f, 0.f), 1.5f, 0.3f, 0.3f);
    expect(zcol_sat_obb(&a, &rot, &c), "obb edge");
    n = c.normal;
    expect(c.depth > 0.05f, "obb edge depth");
    expect(fabsf(n.x) < 0.2f && fabsf(n.y) > 0.4f && fabsf(n.z) > 0.4f,
           "obb edge cross axis");
    rot.center = vec(0.f, 3.f, 0.f);
    expect(!zcol_sat_obb(&a, &rot, &c) && zero_contact(c), "obb rot sep");
    rot.center = vec(1.2f, 1.2f, 0.f);
    rot.axes[0] = vec(2.f, 0.f, 0.f);
    expect(!zcol_sat_obb(&a, &rot, &c) && zero_contact(c), "obb not ortho");
    rot = obb_id(vec(0.f, 0.f, 0.f), -1.f, 1.f, 1.f);
    expect(!zcol_sat_obb(&a, &rot, &c) && zero_contact(c), "obb neg half");
    expect(!zcol_sat_obb(NULL, &a, &c) && zero_contact(c), "obb null");
}

static void cube_at(struct zcol_vec3 *v, float x, float y, float z, float h)
{
    int i;
    for (i = 0; i < 8; i++) {
        v[i].x = x + ((i & 1) ? h : -h);
        v[i].y = y + ((i & 2) ? h : -h);
        v[i].z = z + ((i & 4) ? h : -h);
    }
}

static void tet_at(struct zcol_vec3 *v, float ox, float oy, float oz)
{
    v[0] = vec(ox, oy, oz);
    v[1] = vec(ox + 2.f, oy, oz);
    v[2] = vec(ox, oy + 2.f, oz);
    v[3] = vec(ox, oy, oz + 2.f);
}

static int unit_n(struct zcol_vec3 n)
{
    float l = n.x * n.x + n.y * n.y + n.z * n.z;
    return near(l, 1.f);
}

static void move_box(struct zcol_aabb *a, struct zcol_vec3 n, float d)
{
    a->min.x += n.x * d;
    a->min.y += n.y * d;
    a->min.z += n.z * d;
    a->max.x += n.x * d;
    a->max.y += n.y * d;
    a->max.z += n.z * d;
}

static void move_cap(struct zcol_capsule *a, struct zcol_vec3 n, float d)
{
    a->a.x += n.x * d;
    a->a.y += n.y * d;
    a->a.z += n.z * d;
    a->b.x += n.x * d;
    a->b.y += n.y * d;
    a->b.z += n.z * d;
}

static void shift_hull(struct zcol_vec3 *dst, const struct zcol_vec3 *src,
                       uint32_t n, struct zcol_vec3 dir, float dist)
{
    uint32_t i;
    for (i = 0; i < n; i++) {
        dst[i].x = src[i].x + dir.x * dist;
        dst[i].y = src[i].y + dir.y * dist;
        dst[i].z = src[i].z + dir.z * dist;
    }
}

static void test_push(const struct zcol_vec3 *av, uint32_t na,
                      const struct zcol_vec3 *bv, uint32_t nb,
                      const char *msg)
{
    struct zcol_hull a, b, m;
    struct zcol_contact c;
    struct zcol_vec3 moved[8];
    a.verts = av;
    a.count = na;
    b.verts = bv;
    b.count = nb;
    expect(zcol_gjk_overlap(&a, &b), msg);
    expect(zcol_gjk_epa(&a, &b, &c), msg);
    expect(c.hit && c.depth > 0.f && unit_n(c.normal), msg);
    shift_hull(moved, av, na, c.normal, c.depth + 2e-3f);
    m.verts = moved;
    m.count = na;
    expect(!zcol_gjk_overlap(&m, &b), msg);
}

static void test_gjk(void)
{
    struct zcol_vec3 ca[8], cb[8], ta[4], tb[4];
    struct zcol_hull a, b;
    struct zcol_contact c;
    struct zcol_vec3 badv;

    cube_at(ca, 0.f, 0.f, 0.f, 1.f);
    cube_at(cb, 5.f, 0.f, 0.f, 1.f);
    a.verts = ca;
    a.count = 8;
    b.verts = cb;
    b.count = 8;
    expect(!zcol_gjk_overlap(&a, &b), "gjk cubes sep");
    expect(!zcol_gjk_epa(&a, &b, &c) && zero_contact(c), "epa cubes sep");
    cube_at(cb, 1.5f, 0.f, 0.f, 1.f);
    test_push(ca, 8, cb, 8, "cube push");
    expect(zcol_gjk_epa(&a, &b, &c), "epa cube");
    expect(near(c.depth, 0.5f) && c.normal.x < -0.9f, "epa cube axis");
    tet_at(ta, 0.f, 0.f, 0.f);
    tet_at(tb, 5.f, 0.f, 0.f);
    a.verts = ta;
    a.count = 4;
    b.verts = tb;
    b.count = 4;
    expect(!zcol_gjk_overlap(&a, &b), "gjk tet sep");
    tet_at(tb, 0.4f, 0.4f, 0.4f);
    test_push(ta, 4, tb, 4, "tet push");
    a.count = 0;
    expect(!zcol_gjk_overlap(&a, &b), "gjk empty");
    expect(!zcol_gjk_epa(&a, &b, &c) && zero_contact(c), "epa empty");
    badv = vec(0.f, nanf(""), 0.f);
    a.verts = &badv;
    a.count = 1;
    expect(!zcol_gjk_overlap(&a, &b) && !zcol_gjk_epa(&a, &b, &c), "gjk nan");
    expect(zero_contact(c), "epa nan zero");
    a.verts = NULL;
    a.count = 3;
    expect(!zcol_gjk_epa(&a, &b, &c) && zero_contact(c), "gjk null verts");
}

static struct zcol_sphere sph(float x, float y, float z, float r)
{
    struct zcol_sphere s;
    s.center = vec(x, y, z);
    s.radius = r;
    return s;
}

static void test_sweep(void)
{
    struct zcol_sweep w;
    struct zcol_aabb box = make_box(-1.f, -1.f, -1.f, 1.f, 1.f, 1.f);
    struct zcol_sphere s = sph(0.f, 0.f, 10.f, 1.f);
    struct zcol_vec3 delta = vec(0.f, 0.f, -10.f);
    const float invsqrt3 = 0.57735026919f;
    float t;

    expect(zcol_sweep_sphere_aabb(s, delta, box, &w), "sweep face");
    expect(near(w.toi, 0.8f) && vnear(w.normal, 0.f, 0.f, 1.f), "sweep face n");
    expect(vnear(w.point, 0.f, 0.f, 1.f), "sweep face p");
    s = sph(3.f, 0.f, 3.f, 1.f);
    delta = vec(-3.f, 0.f, -3.f);
    expect(zcol_sweep_sphere_aabb(s, delta, box, &w), "sweep edge");
    t = (2.f - 0.70710678118f) / 3.f;
    expect(near(w.toi, t), "sweep edge t");
    expect(near(w.normal.y, 0.f) && w.normal.x > 0.5f && w.normal.z > 0.5f,
           "sweep edge n");
    s = sph(3.f, 3.f, 3.f, 1.f);
    delta = vec(-3.f, -3.f, -3.f);
    expect(zcol_sweep_sphere_aabb(s, delta, box, &w), "sweep corner");
    t = (2.f - invsqrt3) / 3.f;
    expect(near(w.toi, t), "sweep corner t");
    expect(vnear(w.normal, invsqrt3, invsqrt3, invsqrt3), "sweep corner n");
    /* One ulp above sqrt(2) so the corner kiss survives double coefficients.
     * sqrtf(2) itself squares to just under 2 and misses in double. */
    s = sph(2.f, 2.f, 3.f, nextafterf(sqrtf(2.f), 2.f));
    delta = vec(0.f, 0.f, -4.f);
    expect(zcol_sweep_sphere_aabb(s, delta, box, &w), "sweep graze");
    expect(near(w.toi, 0.5f), "sweep graze t");
    s = sph(0.f, 0.f, 10.f, 1.f);
    delta = vec(0.f, 0.f, 1.f);
    expect(!zcol_sweep_sphere_aabb(s, delta, box, &w) && zero_sweep(w), "sweep away");
    delta = vec(0.f, -10.f, 0.f);
    s = sph(5.f, 0.f, 0.f, 1.f);
    expect(!zcol_sweep_sphere_aabb(s, delta, box, &w) && zero_sweep(w), "sweep miss");
    s = sph(0.f, 0.f, 0.f, 0.5f);
    delta = vec(0.f, 0.f, 0.f);
    expect(zcol_sweep_sphere_aabb(s, delta, box, &w) && w.toi == 0.f, "sweep inside");
    s = sph(0.f, 0.f, 1.2f, 0.5f);
    expect(zcol_sweep_sphere_aabb(s, delta, box, &w) && near(w.toi, 0.f), "sweep already");
    expect(w.normal.z > 0.9f, "sweep already n");
    s.radius = -1.f;
    expect(!zcol_sweep_sphere_aabb(s, delta, box, &w) && zero_sweep(w), "sweep neg");
    s = sph(0.f, 0.f, 10.f, 1.f);
    delta.z = nanf("");
    expect(!zcol_sweep_sphere_aabb(s, delta, box, &w) && zero_sweep(w), "sweep nan");
}
