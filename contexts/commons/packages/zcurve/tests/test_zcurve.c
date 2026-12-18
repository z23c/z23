/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zcurve/zcurve.h"

#include <float.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

static int g_fails;

static void expect(int cond, const char *name)
{
    if (!cond) {
        fprintf(stderr, "fail %s\n", name);
        g_fails++;
    }
}

static int near(float a, float b, float eps)
{
    return fabsf(a - b) <= eps;
}

static int vec_eq(struct zcv_vec3 a, struct zcv_vec3 b)
{
    return a.x == b.x && a.y == b.y && a.z == b.z;
}

static uint64_t fnv_byte(uint64_t h, unsigned char b)
{
    h ^= (uint64_t)b;
    h *= 0x100000001b3ULL;
    return h;
}

static uint64_t fnv_f(uint64_t h, float f)
{
    uint32_t u = 0;
    memcpy(&u, &f, sizeof u);
    h = fnv_byte(h, (unsigned char)(u & 0xffu));
    h = fnv_byte(h, (unsigned char)((u >> 8) & 0xffu));
    h = fnv_byte(h, (unsigned char)((u >> 16) & 0xffu));
    return fnv_byte(h, (unsigned char)((u >> 24) & 0xffu));
}

static void test_endpoints(void)
{
    struct zcv_vec3 bez[4] = {
        {1.f, 2.f, 3.f}, {4.f, 5.f, 6.f}, {7.f, 0.f, -1.f}, {-2.f, 8.f, 1.f}
    };
    struct zcv_vec3 cr[4] = {
        {0.f, 0.f, 0.f}, {1.f, 2.f, 3.f}, {4.f, 1.f, 0.f}, {6.f, 2.f, 1.f}
    };
    struct zcv_vec3 pos, tan;
    expect(zcv_bezier3_eval(bez, 0.f, &pos, &tan) && vec_eq(pos, bez[0]), "bez0");
    expect(zcv_bezier3_eval(bez, 1.f, &pos, &tan) && vec_eq(pos, bez[3]), "bez1");
    expect(zcv_catmull_rom_eval(cr, 0.f, &pos, &tan) && vec_eq(pos, cr[1]), "cr0");
    expect(zcv_catmull_rom_eval(cr, 1.f, &pos, &tan) && vec_eq(pos, cr[2]), "cr1");
    expect(zcv_bezier3_eval(bez, 0.5f, &pos, &tan), "bez mid");
    expect(zcv_catmull_rom_eval(cr, 0.5f, &pos, &tan), "cr mid");
}

static void test_line_and_quarter(void)
{
    struct zcv_vec3 line[4] = {
        {0.f, 0.f, 0.f}, {1.f, 0.f, 0.f}, {2.f, 0.f, 0.f}, {3.f, 0.f, 0.f}
    };
    const float k = 0.5522847498f;
    struct zcv_vec3 arc[4] = {
        {1.f, 0.f, 0.f}, {1.f, k, 0.f}, {k, 1.f, 0.f}, {0.f, 1.f, 0.f}
    };
    float cum[257];
    struct zcv_arc_lut lut = {.cum_len = cum};
    struct zcv_vec3 pos, tan;
    expect(zcv_bezier3_build_lut(line, &lut, 33), "line lut");
    expect(near(lut.total_len, 3.f, 1e-4f), "line len");
    expect(lut.cum_len[0] == 0.f, "line origin");
    expect(zcv_bezier3_eval(line, 0.5f, &pos, &tan) && near(pos.x, 1.5f, 1e-5f),
           "line mid");
    expect(zcv_bezier3_build_lut(arc, &lut, 257), "arc lut");
    expect(near(lut.total_len, (float)(acosf(-1.f) * 0.5f), 2e-3f), "quarter");
}

static void test_speed_and_frame(void)
{
    struct zcv_vec3 p[4] = {
        {0.f, 0.f, 0.f}, {0.2f, 1.f, 0.f}, {0.8f, 1.f, 0.3f}, {1.f, 0.f, 0.6f}
    };
    float cum[128];
    struct zcv_arc_lut lut = {.cum_len = cum};
    struct zcv_vec3 prev, pos, tan, up = {0.f, 1.f, 0.f};
    struct zcv_frame fr;
    float step = 0.f;
    int i;
    expect(zcv_bezier3_build_lut(p, &lut, 128), "speed lut");
    expect(zcv_arc_lut_param(&lut, 0.f, &step) && step == 0.f, "t0");
    expect(zcv_arc_lut_param(&lut, lut.total_len, &step) && step == 1.f, "t1");
    expect(zcv_bezier3_eval(p, 0.f, &prev, &tan), "speed start");
    step = 0.f;
    for (i = 1; i <= 8; i++) {
        float dist = lut.total_len * ((float)i / 8.f);
        float t = 0.f;
        float dx, dy, dz, len;
        expect(zcv_arc_lut_param(&lut, dist, &t), "param");
        expect(zcv_bezier3_eval(p, t, &pos, &tan), "speed pos");
        dx = pos.x - prev.x;
        dy = pos.y - prev.y;
        dz = pos.z - prev.z;
        len = sqrtf(dx * dx + dy * dy + dz * dz);
        if (i > 1)
            expect(near(len, step, 0.02f), "equal step");
        step = len;
        prev = pos;
    }
    expect(zcv_bezier3_frame(p, 0.35f, up, &fr), "frame");
    expect(near(fr.tangent.x * fr.normal.x + fr.tangent.y * fr.normal.y +
                    fr.tangent.z * fr.normal.z, 0.f, 1e-5f), "tn");
    expect(near(fr.tangent.x * fr.binormal.x + fr.tangent.y * fr.binormal.y +
                    fr.tangent.z * fr.binormal.z, 0.f, 1e-5f), "tb");
    expect(near(fr.normal.x * fr.binormal.x + fr.normal.y * fr.binormal.y +
                    fr.normal.z * fr.binormal.z, 0.f, 1e-5f), "nb");
    expect(near(sqrtf(fr.tangent.x * fr.tangent.x + fr.tangent.y * fr.tangent.y +
                      fr.tangent.z * fr.tangent.z), 1.f, 1e-5f), "ut");
    expect(near(sqrtf(fr.normal.x * fr.normal.x + fr.normal.y * fr.normal.y +
                      fr.normal.z * fr.normal.z), 1.f, 1e-5f), "un");
    expect(near(sqrtf(fr.binormal.x * fr.binormal.x + fr.binormal.y * fr.binormal.y +
                      fr.binormal.z * fr.binormal.z), 1.f, 1e-5f), "ub");
    up = fr.tangent;
    expect(zcv_bezier3_frame(p, 0.35f, up, &fr), "parallel up");
}

static void test_ease(void)
{
    enum zcv_ease kinds[8] = {
        ZCV_EASE_LINEAR, ZCV_EASE_IN_QUAD, ZCV_EASE_OUT_QUAD, ZCV_EASE_IN_OUT_QUAD,
        ZCV_EASE_IN_CUBIC, ZCV_EASE_OUT_CUBIC, ZCV_EASE_IN_OUT_CUBIC, ZCV_EASE_SMOOTHSTEP
    };
    int k, i;
    for (k = 0; k < 8; k++) {
        float prev = 0.f;
        float y = -1.f;
        expect(zcv_ease_eval(kinds[k], 0.f, &y) && y == 0.f, "ease0");
        expect(zcv_ease_eval(kinds[k], 1.f, &y) && y == 1.f, "ease1");
        prev = 0.f;
        for (i = 0; i <= 20; i++) {
            float t = (float)i / 20.f;
            expect(zcv_ease_eval(kinds[k], t, &y), "ease");
            expect(y + 1e-6f >= prev, "mono");
            prev = y;
        }
    }
}

static int pos_zero(struct zcv_vec3 v)
{
    return v.x == 0.f && v.y == 0.f && v.z == 0.f;
}

static float vdot(struct zcv_vec3 a, struct zcv_vec3 b)
{
    return a.x * b.x + a.y * b.y + a.z * b.z;
}

static void test_clear_failed_eval(void)
{
    struct zcv_vec3 p[4] = {
        {0.f, 0.f, 0.f}, {1.f, 0.f, 0.f}, {2.f, 0.f, 0.f}, {3.f, 0.f, 0.f}
    };
    struct zcv_vec3 bad[4] = {
        {0.f, 0.f, 0.f}, {0.f, 0.f, 0.f}, {1.f, 0.f, 0.f}, {2.f, 0.f, 0.f}
    };
    struct zcv_vec3 pos = {9.f, 8.f, 7.f};
    struct zcv_vec3 tan;
    expect(!zcv_bezier3_eval(p, -0.2f, &pos, &tan) && pos_zero(pos), "bez clear t");
    pos = (struct zcv_vec3){9.f, 8.f, 7.f};
    expect(!zcv_bezier3_eval(NULL, 0.f, &pos, &tan) && pos_zero(pos), "bez clear null");
    pos = (struct zcv_vec3){9.f, 8.f, 7.f};
    expect(!zcv_bezier3_eval(p, 0.5f, NULL, &tan), "bez null pos");
    pos = (struct zcv_vec3){9.f, 8.f, 7.f};
    expect(!zcv_catmull_rom_eval(p, 2.f, &pos, &tan) && pos_zero(pos), "cr clear t");
    pos = (struct zcv_vec3){9.f, 8.f, 7.f};
    expect(!zcv_catmull_rom_eval(bad, 0.4f, &pos, &tan) && pos_zero(pos), "cr clear deg");
    expect(!zcv_catmull_rom_eval(p, 0.5f, NULL, &tan), "cr null pos");
}

static void test_huge_parallel_frame(void)
{
    struct zcv_vec3 p[4] = {
        {0.f, 0.f, 0.f}, {1.f, 0.2f, 0.f}, {2.f, -0.1f, 0.3f}, {3.f, 0.4f, 0.1f}
    };
    struct zcv_vec3 pos, tan, up;
    struct zcv_frame fr;
    expect(zcv_bezier3_eval(p, 0.25f, &pos, &tan), "frame tan");
    up.x = tan.x * 1048576.f;
    up.y = tan.y * 1048576.f;
    up.z = tan.z * 1048576.f;
    expect(zcv_bezier3_frame(p, 0.25f, up, &fr), "huge parallel");
    expect(fabsf(vdot(fr.tangent, fr.binormal)) < 1e-6f, "tb huge");
    expect(fabsf(vdot(fr.tangent, fr.normal)) < 1e-6f, "tn huge");
}

static void test_lut_overflow(void)
{
    struct zcv_vec3 huge[4] = {
        {-FLT_MAX, 0.f, 0.f}, {-FLT_MAX, 0.f, 0.f},
        {FLT_MAX, 0.f, 0.f}, {FLT_MAX, 0.f, 0.f}
    };
    float cum[4] = {4.f, 5.f, 6.f, 7.f};
    struct zcv_arc_lut lut = {.cum_len = cum, .sample_count = 4, .total_len = 9.f};
    float mid[3] = {0.f, 5.f, 6.f};
    struct zcv_arc_lut wide = {.cum_len = mid, .sample_count = 3u, .total_len = 9.f};
    expect(!zcv_bezier3_build_lut(huge, &lut, 2), "lut overflow");
    expect(lut.sample_count == 0u && lut.total_len == 0.f && lut.cum_len == NULL,
           "lut meta clear");
    expect(cum[0] == 0.f && cum[1] == 0.f, "lut bins clear");
    expect(!zcv_bezier3_build_lut(huge, &wide, 3), "lut eval overflow");
    expect(wide.sample_count == 0u && wide.total_len == 0.f && wide.cum_len == NULL,
           "lut fields clear");
    expect(mid[0] == 0.f && mid[1] == 0.f && mid[2] == 0.f, "lut cum3 clear");
}

static void test_ease_kind_before_ends(void)
{
    float y = 4.f;
    expect(!zcv_ease_eval((enum zcv_ease)99, 0.f, &y) && y == 0.f, "ease kind t0");
    y = 4.f;
    expect(!zcv_ease_eval((enum zcv_ease)99, 1.f, &y) && y == 0.f, "ease kind t1");
    y = 4.f;
    expect(!zcv_ease_eval((enum zcv_ease)99, 0.4f, &y) && y == 0.f, "ease kind mid");
}

static void test_reject(void)
{
    struct zcv_vec3 p[4] = {
        {0.f, 0.f, 0.f}, {1.f, 0.f, 0.f}, {2.f, 0.f, 0.f}, {3.f, 0.f, 0.f}
    };
    struct zcv_vec3 bad[4] = {
        {0.f, 0.f, 0.f}, {0.f, 0.f, 0.f}, {1.f, 0.f, 0.f}, {2.f, 0.f, 0.f}
    };
    struct zcv_vec3 same[4] = {
        {1.f, 1.f, 1.f}, {1.f, 1.f, 1.f}, {1.f, 1.f, 1.f}, {1.f, 1.f, 1.f}
    };
    struct zcv_vec3 pos, tan, up = {0.f, 0.f, 0.f};
    struct zcv_frame fr;
    float cum[4];
    struct zcv_arc_lut lut = {.cum_len = cum};
    float y = 0.f;
    float t = 0.f;
    p[0].x = nanf("");
    expect(!zcv_bezier3_eval(p, 0.5f, &pos, &tan), "nan pt");
    p[0].x = 0.f;
    expect(!zcv_bezier3_eval(p, nanf(""), &pos, &tan), "nan t");
    expect(!zcv_bezier3_eval(p, -0.1f, &pos, &tan), "lo t");
    expect(!zcv_bezier3_eval(p, 1.1f, &pos, &tan), "hi t");
    expect(!zcv_bezier3_eval(NULL, 0.5f, &pos, &tan), "null bez");
    expect(!zcv_catmull_rom_eval(bad, 0.2f, &pos, &tan), "cr deg");
    expect(!zcv_bezier3_build_lut(p, &lut, 1), "n1");
    expect(!zcv_bezier3_build_lut(p, &lut, 1025), "n1025");
    lut.cum_len = NULL;
    expect(!zcv_bezier3_build_lut(p, &lut, 4), "null cum");
    lut.cum_len = cum;
    expect(zcv_bezier3_build_lut(p, &lut, 4), "ok lut");
    expect(!zcv_arc_lut_param(&lut, -1.f, &t), "neg dist");
    expect(!zcv_arc_lut_param(&lut, lut.total_len + 1.f, &t), "over dist");
    expect(!zcv_ease_eval((enum zcv_ease)99, 0.4f, &y), "ease kind");
    expect(!zcv_bezier3_frame(same, 0.5f, up, &fr), "flat frame");
    up.y = nanf("");
    expect(!zcv_bezier3_frame(p, 0.5f, up, &fr), "nan up");
}

static uint64_t digest(void)
{
    struct zcv_vec3 p[4] = {
        {0.f, 0.f, 0.f}, {0.25f, 0.8f, 0.1f}, {0.7f, 0.9f, -0.2f}, {1.f, 0.1f, 0.4f}
    };
    struct zcv_vec3 q[4] = {
        {-1.f, 0.2f, 0.f}, {0.f, 0.f, 0.f}, {1.f, 0.5f, 0.2f}, {1.5f, -0.2f, 0.4f}
    };
    float cum[64];
    struct zcv_arc_lut lut = {.cum_len = cum};
    struct zcv_vec3 pos, tan, up = {0.f, 1.f, 0.f};
    struct zcv_frame fr;
    uint64_t h = 14695981039346656037ULL;
    int i;
    for (i = 0; i <= 8; i++) {
        float t = (float)i / 8.f;
        zcv_bezier3_eval(p, t, &pos, &tan);
        h = fnv_f(h, pos.x);
        h = fnv_f(h, pos.y);
        h = fnv_f(h, pos.z);
        h = fnv_f(h, tan.x);
        zcv_catmull_rom_eval(q, t, &pos, &tan);
        h = fnv_f(h, pos.x);
        h = fnv_f(h, tan.y);
    }
    zcv_bezier3_build_lut(p, &lut, 64);
    h = fnv_f(h, lut.total_len);
    for (i = 0; i <= 4; i++) {
        float dist = lut.total_len * ((float)i / 4.f);
        float t = 0.f;
        zcv_arc_lut_param(&lut, dist, &t);
        h = fnv_f(h, t);
    }
    zcv_bezier3_frame(p, 0.4f, up, &fr);
    h = fnv_f(h, fr.normal.x);
    h = fnv_f(h, fr.binormal.z);
    for (i = 0; i < 8; i++) {
        float y = 0.f;
        zcv_ease_eval((enum zcv_ease)i, 0.35f, &y);
        h = fnv_f(h, y);
    }
    return h;
}

int main(void)
{
    uint64_t h;
    test_endpoints();
    test_line_and_quarter();
    test_speed_and_frame();
    test_ease();
    test_reject();
    test_clear_failed_eval();
    test_huge_parallel_frame();
    test_lut_overflow();
    test_ease_kind_before_ends();
    h = digest();
    printf("fnv1a64 %016llx\n", (unsigned long long)h);
    expect(h == 0xde2ae03e37c5f3deULL, "digest");
    if (g_fails) {
        fprintf(stderr, "%d failure(s)\n", g_fails);
        return 1;
    }
    puts("ok");
    return 0;
}
