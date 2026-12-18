/* SPDX-License-Identifier: Apache-2.0 */
#include "legacy.h"
#include "geometry.h"

static void test_twist(void)
{
    zanim_vec3 x = {1, 0, 0}, p, n;
    zanim_dq q[4] = {0};
    zanim_trs twist = ident(0, 0, 0);
    expect(!zanim_dq_from_trs(twist, q), "identity");
    twist.r = (zanim_quat){0, 0, 1, 0};
    expect(!zanim_dq_from_trs(twist, q+1), "half turn");
    float w[] = {0.5f, 0.5f, 0, 0};
    expect(!zanim_skin4(q, w, x, x, &p, &n), "twist");
    double radius = hypot(p.x, p.y);
    expect(fabs(radius-1) < 1e-5 && vec_near(p, 0, 1, 0), "rigid radius");
    expect(fabs(hypot(n.x, n.y)-1) < 1e-5 && vec_near(n, 0, 1, 0), "normal");
    float end[] = {0, 1, 0, 0};
    expect(!zanim_skin4(q, end, x, x, &p, &n), "endpoint");
    double lbs = hypot(w[0]*x.x + w[1]*p.x, w[0]*x.y + w[1]*p.y);
    expect(lbs == 0, "linear collapse");
    printf("twist radius %.6f linear %.6f\n", radius, lbs);

    twist.t = (zanim_vec3){3, 4, 5};
    expect(!zanim_dq_from_trs(twist, q), "translation");
    q[1] = (zanim_dq){{0, 0, -1, 0}, {-2, 1.5f, 0, 2.5f}};
    q[2] = q[0];
    q[3] = q[1];
    float equal[] = {0.25f, 0.25f, 0.25f, 0.25f};
    expect(!zanim_skin4(q, equal, x, x, &p, &n) &&
           vec_near(p, 2, 4, 5) && vec_near(n, -1, 0, 0), "four antipodes");
    w[0] = NAN;
    expect(zanim_skin4(q, w, x, x, &p, &n) != 0, "nan weight");
    memset(w, 0, sizeof w);
    expect(zanim_skin4(q, w, x, x, &p, &n) != 0, "empty influences");
}

static void test_layers(void)
{
    zanim_trs base[] = {ident(1, 0, 0), ident(0, 1, 0)};
    zanim_trs layer[] = {ident(3, 2, 1), ident(0, 0, 0)}, out[2];
    layer[1].r = (zanim_quat){1, 0, 0, 0};
    float mask[] = {0, 1};
    expect(!zanim_layer(base, layer, mask, 2, 0.5f, false, out), "masked");
    expect(!memcmp(out, base, sizeof *base), "lower unchanged");
    expect(quat_near(out[1].r, 0.70710678f, 0, 0, 0.70710678f), "upper turn");
    base[1].r = (zanim_quat){0, 1, 0, 0};
    expect(!zanim_layer(base, layer, mask, 2, 0.5f, true, base), "add in place");
    expect(quat_near(base[1].r, 0, 0.70710678f, -0.70710678f, 0), "local order");
    mask[0] = NAN;
    expect(zanim_layer(base, layer, mask, 2, 1, false, out) != 0, "nan mask");
    mask[0] = 0;
    layer[1].r.x = NAN;
    expect(zanim_layer(base, layer, mask, 2, 1, true, out) != 0, "nan layer");
}

static void test_palette(void)
{
    zanim_trs local[] = {ident(2, 0, 0), ident(1, 0, 0)}, model[2], delta;
    zanim_bone bones[] = {{-1, local[0]}, {0, local[1]}};
    zanim_dq q[2];
    local[0].r = (zanim_quat){0, 0, 1, 0};
    expect(!zanim_fk(bones, local, 2, model, q), "palette");
    expect(vec_near(model[1].t, 1, 0, 0), "rotated child");
    expect(!zanim_dq_to_trs(q[1], &delta) && vec_near(delta.t, 4, 0, 0),
           "model times inverse bind");
    bones[0].parent_idx = 1;
    expect(zanim_fk(bones, local, 2, model, q) != 0, "cycle");
    bones[0].parent_idx = -1;
    local[0].r.z = 0;
    expect(zanim_fk(bones, local, 2, model, q) != 0, "zero local");
    expect(zanim_dq_from_trs(local[0], q) != 0, "zero quaternion");
    local[0].r.z = NAN;
    expect(zanim_dq_from_trs(local[0], q) != 0, "nan quaternion");
}

static double angle_error(zanim_quat a, zanim_quat b)
{
    double x[] = {a.x, a.y, a.z, a.w}, y[] = {b.x, b.y, b.z, b.w};
    double xx = 0, xy = 0, yy = 0;
    for (int i = 0; i < 4; ++i) {
        xx += x[i]*x[i];
        xy += x[i]*y[i];
        yy += y[i]*y[i];
    }
    if (!(xx > 0 && yy > 0) || !isfinite(xy) || fabs(yy-1) > 1e-5)
        return INFINITY;
    return 2*acos(fmin(1, fabs(xy)/sqrt(xx*yy)));
}

static void test_corruption(void)
{
    zanim_trs pose = ident(0, 0, 0), out;
    uint8_t blob[52];
    expect(!zanim_encode(&pose, 1, 1, blob, sizeof blob), "single encode");
    for (size_t i = 0; i < sizeof blob; ++i) {
        blob[i] ^= 1;
        expect(zanim_decode(blob, sizeof blob, 1, 1, &out) != 0, "mutation");
        blob[i] ^= 1;
    }
    blob[41] |= 128;
    uint32_t crc = zanim_digest(blob, 48);
    for (unsigned i = 0; i < 4; ++i)
        blob[48+i] = (uint8_t)(crc >> (8*i));
    expect(zanim_decode(blob, sizeof blob, 1, 1, &out) != 0, "reserved bit");
    expect(!zanim_clip_size(UINT32_MAX, UINT32_MAX), "overflow");
    expect(zanim_encode(&pose, 1, 1, blob, 51) != 0, "short output");
    pose.r.w = 0;
    expect(zanim_encode(&pose, 1, 1, blob, sizeof blob) != 0, "zero track");
    expect(zanim_digest((const uint8_t *)"123456789", 9) == 0xcbf43926u, "crc vector");
}

static void test_codec(void)
{
    enum { bones = 64, frames = 60, count = bones*frames };
    static zanim_trs src[count], dst[count];
    static uint8_t blob[48000], repeat[48000];
    for (int i = 0; i < count; ++i) {
        double a = i * 0.017, b = i * 0.031;
        src[i] = ident(3*sin(a), 5*cos(b), i % bones);
        src[i].r = (zanim_quat){sin(a)*cos(b), sin(a)*sin(b), cos(a)*sin(b), cos(a)*cos(b)};
    }
    size_t size = zanim_clip_size(bones, frames);
    double ratio = (double)sizeof src / size;
    expect(size && size <= sizeof blob && ratio >= 3.2, "size");
    if (!size || size > sizeof blob)
        return;
    expect(!zanim_encode(src, bones, frames, blob, size), "pack");
    expect(!zanim_encode(src, bones, frames, repeat, size) &&
           !memcmp(blob, repeat, size), "deterministic bytes");
    expect(!zanim_decode(blob, size, bones, frames, dst), "unpack");
    for (size_t i = 0; i < size; ++i)
        expect(zanim_decode(blob, i, bones, frames, dst) != 0, "truncated");
    double angle = 0, distance = 0;
    for (int i = 0; i < count; ++i) {
        zanim_vec3 t = src[i].t, u = dst[i].t;
        double e = angle_error(src[i].r, dst[i].r);
        double d = hypot(hypot(t.x-u.x, t.y-u.y), t.z-u.z);
        expect(e < 0.0002 && d < 0.0005, "pose precision");
        angle = fmax(angle, e);
        distance = fmax(distance, d);
    }
    printf("%zu bytes %.4fx max %.8f rad %.5f mm digest %08x\n",
           size, ratio, angle, distance*1000, (unsigned)zanim_digest(blob, size-4));
}

int main(void)
{
    test_topology();
    test_sample();
    test_blend_fk();
    test_ik();
    test_box();
    test_sphere_grid();
    test_material();
    test_twist();
    test_layers();
    test_palette();
    test_corruption();
    test_codec();
    if (g_fails) {
        fprintf(stderr, "%d failed\n", g_fails);
        return 1;
    }
    printf("ok\n");
    return 0;
}
