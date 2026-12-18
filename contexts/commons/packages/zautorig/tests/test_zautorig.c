/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zautorig/zautorig.h"
#include <float.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

#define CHECK(c) do { if (!(c)) { \
    printf("FAIL %s:%d %s\n", __func__, __LINE__, #c); return 1; } } while (0)

enum part { P_HEAD, P_TORSO, P_L_ARM, P_R_ARM, P_L_LEG, P_R_LEG,
            P_L_HAND, P_R_HAND, P_L_FOOT, P_R_FOOT };

#define MAX_V 4096
#define RING 48

static float g_pos[3 * MAX_V];
static enum part g_part[MAX_V];
static size_t g_n;
static uint64_t g_digest = UINT64_C(14695981039346656037);

static void mix(int64_t v)
{
    g_digest = (g_digest ^ (uint64_t)v) * UINT64_C(1099511628211);
}

static void add(double x, double y, double z, enum part part)
{
    if (g_n >= MAX_V) return;
    g_pos[3 * g_n] = (float)x;
    g_pos[3 * g_n + 1] = (float)y;
    g_pos[3 * g_n + 2] = (float)z;
    g_part[g_n++] = part;
}

static void ring_y(double cx, double y, double rx, double rz, enum part part)
{
    for (int i = 0; i < RING; ++i) {
        double t = i * (2.0 * acos(-1.0) / RING);
        add(cx + rx * cos(t), y, rz * sin(t), part);
    }
}

/* A limb tube in the XY plane from (x0, y0) to (x1, y1). */
static void arm(double side, double x1, double y1)
{
    double x0 = 0.21, y0 = 1.43, len = hypot(x1 - x0, y1 - y0);
    double nx = -(y1 - y0) / len, ny = (x1 - x0) / len;
    enum part upper = side > 0 ? P_L_ARM : P_R_ARM;
    enum part hand = side > 0 ? P_L_HAND : P_R_HAND;
    for (int s = 0; s <= 20; ++s) {
        double u = s / 20.0;
        double x = x0 + u * (x1 - x0), y = y0 + u * (y1 - y0);
        for (int i = 0; i < 8; ++i) {
            double t = i * (acos(-1.0) / 4.0), r = 0.035 * cos(t);
            add(side * (x + r * nx), y + r * ny, 0.035 * sin(t),
                u >= 0.9 ? hand : upper);
        }
    }
}

static void leg(double side)
{
    for (int s = 0; s <= 16; ++s)
        ring_y(side * 0.095, 0.08 + s * 0.05, 0.06, 0.06,
               side > 0 ? P_L_LEG : P_R_LEG);
    for (int i = 0; i <= 8; ++i)
        for (int k = -1; k <= 1; ++k) {
            enum part foot = side > 0 ? P_L_FOOT : P_R_FOOT;
            add(side * 0.095 + k * 0.04, 0.0, -0.05 + i * 0.03, foot);
            add(side * 0.095 + k * 0.04, 0.05, -0.05 + i * 0.02, foot);
        }
}

/* 1.78 m humanoid; the hands end at (hand_x, hand_y) mirrored. */
static void build_body(double hand_x, double hand_y)
{
    g_n = 0;
    for (int s = 0; s <= 12; ++s)
        ring_y(0.0, 0.91 + s * 0.045, 0.17, 0.10, P_TORSO);
    ring_y(0.0, 1.50, 0.05, 0.05, P_TORSO);
    for (int s = 0; s <= 6; ++s) {
        double dy = -0.09 + s * 0.03, r = sqrt(0.0121 - dy * dy);
        ring_y(0.0, 1.67 + dy, r > 0.02 ? r : 0.02, r, P_HEAD);
    }
    for (int s = 0; s < 2; ++s) {
        double side = s ? -1.0 : 1.0;
        arm(side, hand_x, hand_y);
        leg(side);
    }
}

static uint32_t weight_bits(const zar_skin *s)
{
    uint32_t bits = 0;
    for (int k = 0; k < 4; ++k)
        if (s->bone_w[k] > 0.0f) bits |= UINT32_C(1) << s->bone_idx[k];
    return bits;
}

static uint32_t side_bits(int base, int count)
{
    return ((UINT32_C(1) << count) - 1u) << base;
}

static int check_weights(const zar_skin *s)
{
    double sum = 0.0;
    for (int k = 0; k < 4; ++k) {
        CHECK(s->bone_idx[k] < ZAR_JOINT_COUNT);
        CHECK(s->bone_w[k] >= 0.0f && s->bone_w[k] <= 1.0f);
        CHECK(s->bone_w[k] > 0.0f || s->bone_idx[k] == 0);
        CHECK(k == 0 || s->bone_w[k] <= s->bone_w[k - 1]);
        sum += s->bone_w[k];
    }
    CHECK(sum == 1.0);
    return 0;
}

#define B(j) (UINT32_C(1) << (j))

/* Bones that must get no weight from a vertex of this part. */
static uint32_t forbidden_bones(enum part part)
{
    uint32_t left = side_bits(ZAR_L_CLAVICLE, ZAR_SIDE_JOINTS);
    uint32_t right = side_bits(ZAR_R_CLAVICLE, ZAR_SIDE_JOINTS);
    uint32_t l_arm = side_bits(ZAR_L_CLAVICLE, 5);
    uint32_t r_arm = side_bits(ZAR_R_CLAVICLE, 5);
    const uint32_t no[10] = {
        [P_L_ARM] = right, [P_L_HAND] = right,
        [P_R_ARM] = left, [P_R_HAND] = left,
        [P_L_LEG] = right | l_arm, [P_L_FOOT] = right | l_arm,
        [P_R_LEG] = left | r_arm, [P_R_FOOT] = left | r_arm,
    };
    return no[part];
}

static int check_vertex(const zar_skin *s, enum part part)
{
    static const uint32_t dominant[10] = {
        [P_HEAD] = B(ZAR_HEAD) | B(ZAR_JAW) | B(ZAR_NECK),
        [P_L_HAND] = B(ZAR_L_HAND) | B(ZAR_L_WRIST),
        [P_R_HAND] = B(ZAR_R_HAND) | B(ZAR_R_WRIST),
        [P_L_FOOT] = B(ZAR_L_ANKLE) | B(ZAR_L_TOE),
        [P_R_FOOT] = B(ZAR_R_ANKLE) | B(ZAR_R_TOE),
    };
    if (check_weights(s)) return 1;
    CHECK(!(weight_bits(s) & forbidden_bones(part)));
    if (dominant[part]) CHECK(dominant[part] & B(s->bone_idx[0]));
    return 0;
}

/* Arm vertices clear of the shoulder bind to arm bones only. */
static int check_arm_clean(const zar_skin *s, size_t i)
{
    double x = g_pos[3 * i];
    enum part part = g_part[i];
    if (part != P_L_ARM && part != P_R_ARM) return 0;
    if (fabs(x) < 0.27) return 0;
    int base = x > 0 ? ZAR_L_CLAVICLE : ZAR_R_CLAVICLE;
    CHECK(!(weight_bits(s) & ~side_bits(base, 5)));
    return 0;
}

static int check_rig(double hand_x, double hand_y)
{
    static zar_skin skin[MAX_V];
    zar_skeleton skel;
    build_body(hand_x, hand_y);
    CHECK(g_n < MAX_V);
    CHECK(zar_autorig_24(g_pos, g_n, &skel, skin) == ZAR_OK);

    size_t head = 0, head_top = 0;
    for (size_t i = 0; i < g_n; ++i) {
        CHECK(!check_vertex(&skin[i], g_part[i]));
        CHECK(!check_arm_clean(&skin[i], i));
        if (g_part[i] == P_HEAD) {
            ++head;
            head_top += skin[i].bone_idx[0] == ZAR_HEAD;
        }
        for (int k = 0; k < 4; ++k) {
            mix(skin[i].bone_idx[k]);
            mix(lroundf(skin[i].bone_w[k] * 1000.0f));
        }
    }
    CHECK(head_top * 4 >= head * 3);

    CHECK(skel.joint[ZAR_L_HAND][0] > 0.0f);
    CHECK(fabsf(skel.joint[ZAR_L_HAND][0] + skel.joint[ZAR_R_HAND][0])
          < 1e-3f);
    CHECK(fabs(skel.joint[ZAR_L_HAND][1] - (1.43 + 0.87 * (hand_y - 1.43)))
          < 0.08);
    CHECK(fabs(skel.joint[ZAR_L_HIP][0] - 0.095) < 0.02);
    CHECK(fabsf(skel.joint[ZAR_L_ANKLE][0] - 0.095f) < 0.02f);
    for (int j = 0; j < ZAR_JOINT_COUNT; ++j)
        for (int k = 0; k < 3; ++k)
            mix(lroundf(skel.joint[j][k] * 1000.0f));
    return 0;
}

static int test_t_pose(void) { return check_rig(0.87, 1.43); }
static int test_a_pose(void) { return check_rig(0.58, 0.92); }
static int test_arms_low(void) { return check_rig(0.33, 0.74); }

static void bounds(const float *v, size_t n, float lo[3], float hi[3])
{
    for (int k = 0; k < 3; ++k) lo[k] = hi[k] = v[k];
    for (size_t i = 0; i < n; ++i)
        for (int k = 0; k < 3; ++k) {
            lo[k] = fminf(lo[k], v[3 * i + (size_t)k]);
            hi[k] = fmaxf(hi[k], v[3 * i + (size_t)k]);
        }
}

/* A 180-unit Z-up scan, offset from the origin, lowest point at z = -42. */
static const float SCAN[12] = { 10, 5, -42,  70, 5, 60,
                                40, 35, 138, 40, 15, 0 };
static const float SCAN_N[12] = { 0, 0, 2,  1, 0, 0,  0, -1, 0,  0, 0, 0 };

static int test_normalize_scan(void)
{
    float out[12], nrm[12], lo[3], hi[3];
    zar_norm_info info;
    zar_norm_opts o = { 1.78f, 0.0f, 1 };
    CHECK(zar_normalize_mesh(SCAN, SCAN_N, 4, &o, out, nrm, &info) == ZAR_OK);
    bounds(out, 4, lo, hi);
    CHECK(fabsf(lo[1]) <= 1e-4f && fabsf(hi[1] - 1.78f) <= 1e-4f);
    CHECK(fabsf(lo[0] + hi[0]) <= 1e-4f && fabsf(lo[2] + hi[2]) <= 1e-4f);
    CHECK(fabsf(info.scale - 1.78f / 180.0f) <= 1e-7f);
    CHECK(fabsf(info.min[1]) <= 1e-4f && fabsf(info.max[1] - 1.78f) <= 1e-4f);
    CHECK(fabsf(nrm[1] - 1.0f) <= 1e-6f);   /* +Z up became +Y, unit */
    CHECK(fabsf(nrm[3] - 1.0f) <= 1e-6f);
    CHECK(fabsf(nrm[8] - 1.0f) <= 1e-6f);   /* -Y became +Z */
    CHECK(nrm[9] == 0.0f && nrm[10] == 0.0f && nrm[11] == 0.0f);
    for (int i = 0; i < 12; ++i) mix(lroundf(out[i] * 1000.0f));
    return 0;
}

static int test_normalize_yaw(void)
{
    float out[12], lo[3], hi[3];
    zar_norm_opts o = { 2.0f, 90.0f, 1 };
    CHECK(zar_normalize_mesh(SCAN, NULL, 4, &o, out, NULL, NULL) == ZAR_OK);
    bounds(out, 4, lo, hi);
    float s = 2.0f / 180.0f;
    CHECK(fabsf((hi[0] - lo[0]) - 30.0f * s) <= 1e-4f);
    CHECK(fabsf((hi[2] - lo[2]) - 60.0f * s) <= 1e-4f);
    CHECK(out[3 * 1 + 2] < out[2]);         /* +X turned toward -Z */
    return 0;
}

static int all_zero(const void *p, size_t n)
{
    const unsigned char *b = p;
    for (size_t i = 0; i < n; ++i)
        if (b[i]) return 0;
    return 1;
}

static int norm_rejects(const float *pos, const float *nrm,
                        const zar_norm_opts *o, int want)
{
    float out[12], out_n[12];
    zar_norm_info info;
    memset(out, 0x5a, sizeof out);
    memset(out_n, 0x5a, sizeof out_n);
    memset(&info, 0x5a, sizeof info);
    CHECK(zar_normalize_mesh(pos, nrm, 4, o, out, nrm ? out_n : NULL,
                             &info) == want);
    CHECK(all_zero(out, sizeof out) && all_zero(&info, sizeof info));
    if (nrm) CHECK(all_zero(out_n, sizeof out_n));
    return 0;
}

static int test_normalize_reject(void)
{
    zar_norm_opts o = { 1.78f, 0.0f, 1 };
    float bad[12], flat[12];
    memcpy(bad, SCAN, sizeof bad);
    bad[4] = NAN;
    CHECK(!norm_rejects(bad, NULL, &o, ZAR_E_NONFINITE));
    CHECK(!norm_rejects(SCAN, bad, &o, ZAR_E_NONFINITE));
    bad[4] = INFINITY;
    CHECK(!norm_rejects(bad, NULL, &o, ZAR_E_NONFINITE));
    memcpy(flat, SCAN, sizeof flat);
    for (int i = 0; i < 4; ++i) flat[3 * i + 2] = 7.0f;
    CHECK(!norm_rejects(flat, NULL, &o, ZAR_E_DEGENERATE));
    CHECK(!norm_rejects(NULL, NULL, &o, ZAR_E_ARG));
    CHECK(!norm_rejects(SCAN, NULL, NULL, ZAR_E_ARG));
    zar_norm_opts h = { 0.0f, 0.0f, 0 }, y = { 1.0f, NAN, 0 };
    CHECK(!norm_rejects(SCAN, NULL, &h, ZAR_E_ARG));
    CHECK(!norm_rejects(SCAN, NULL, &y, ZAR_E_ARG));
    float out[12];
    memcpy(out, SCAN, sizeof out);
    CHECK(zar_normalize_mesh(SCAN, NULL, 0, &o, out, NULL, NULL)
          == ZAR_E_ARG);
    CHECK(zar_normalize_mesh(out, NULL, 4, &o, out, NULL, NULL)
          == ZAR_E_ARG);
    CHECK(memcmp(out, SCAN, sizeof out) == 0);
    return 0;
}

static int rig_rejects(const float *pos, int want)
{
    zar_skin skin[4];
    zar_skeleton skel;
    memset(skin, 0x5a, sizeof skin);
    memset(&skel, 0x5a, sizeof skel);
    CHECK(zar_autorig_24(pos, 4, &skel, skin) == want);
    CHECK(all_zero(skin, sizeof skin) && all_zero(&skel, sizeof skel));
    return 0;
}

static int test_rig_reject(void)
{
    float bad[12], flat[12] = { 0, 1, 0, 1, 1, 0, 2, 1, 0, 3, 1, 1 };
    zar_skin skin[4];
    zar_skeleton skel;
    memcpy(bad, SCAN, sizeof bad);
    bad[7] = NAN;
    CHECK(!rig_rejects(bad, ZAR_E_NONFINITE));
    CHECK(!rig_rejects(flat, ZAR_E_DEGENERATE));
    CHECK(!rig_rejects(NULL, ZAR_E_ARG));
    CHECK(zar_autorig_24(SCAN, 0, &skel, skin) == ZAR_E_ARG);
    CHECK(zar_autorig_24(SCAN, 4, NULL, skin) == ZAR_E_ARG);
    CHECK(zar_autorig_24(SCAN, 4, &skel, NULL) == ZAR_E_ARG);
    return 0;
}

/* A zero count still clears the fixed-size outputs. */
static int test_zero_count(void)
{
    zar_norm_opts o = { 1.78f, 0.0f, 1 };
    zar_norm_info info;
    zar_skeleton skel;
    zar_skin skin[1];
    float out[3];
    memset(&info, 0x5a, sizeof info);
    memset(&skel, 0x5a, sizeof skel);
    CHECK(zar_normalize_mesh(SCAN, NULL, 0, &o, out, NULL, &info)
          == ZAR_E_ARG);
    CHECK(all_zero(&info, sizeof info));
    CHECK(zar_autorig_24(SCAN, 0, &skel, skin) == ZAR_E_ARG);
    CHECK(all_zero(&skel, sizeof skel));
    return 0;
}

static int test_overlap(void)
{
    union { float v[13]; zar_norm_opts opts; zar_norm_info info; } u;
    union { zar_skeleton skel; zar_skin skin[4]; } r;
    zar_norm_opts o = { 1.78f, 0, 1 };
    float out[12];
    memcpy(out, SCAN, sizeof out);
    memcpy(u.v, SCAN, sizeof SCAN);
    CHECK(zar_normalize_mesh(u.v, NULL, 4, &o, u.v + 1, NULL, NULL) == ZAR_E_ARG);
    CHECK(zar_normalize_mesh(u.v, NULL, 4, &o, out, NULL, &u.info) == ZAR_E_ARG);
    CHECK(zar_normalize_mesh(SCAN, SCAN_N, 4, &o, out, u.v, &u.info) == ZAR_E_ARG);
    CHECK(memcmp(u.v, SCAN, sizeof SCAN) == 0);
    CHECK(memcmp(out, SCAN, sizeof out) == 0);
    u.opts = o;
    CHECK(zar_normalize_mesh(SCAN, NULL, 4, &u.opts, u.v, NULL, NULL) == ZAR_E_ARG);
    CHECK(u.opts.target_height_m == o.target_height_m);
    memset(&r, 0x5a, sizeof r);
    CHECK(zar_autorig_24(SCAN, 4, &r.skel, r.skin) == ZAR_E_ARG);
    CHECK(*(unsigned char *)&r == 0x5a);
    return 0;
}

static int test_extremes(void)
{
    zar_norm_opts o = { 1.0f, 0, 0 };
    float v[12] = { -ZAR_COORD_MAX, 0, 0, ZAR_COORD_MAX, 1, 0 };
    CHECK(!norm_rejects(v, NULL, &o, ZAR_E_DEGENERATE));
    CHECK(!rig_rejects(v, ZAR_E_DEGENERATE));
    v[4] = FLT_MAX;
    CHECK(!norm_rejects(v, NULL, &o, ZAR_E_NONFINITE));
    CHECK(!rig_rejects(v, ZAR_E_NONFINITE));
    v[4] = -INFINITY;
    CHECK(!rig_rejects(v, ZAR_E_NONFINITE));
    o.target_height_m = FLT_TRUE_MIN;
    CHECK(!norm_rejects(SCAN, SCAN_N, &o, ZAR_E_DEGENERATE));
    return 0;
}

int main(void)
{
    if (test_overlap() || test_extremes()) return 1;
    if (test_t_pose() || test_a_pose() || test_arms_low() ||
        test_normalize_scan() || test_normalize_yaw() ||
        test_normalize_reject() || test_rig_reject() || test_zero_count())
        return 1;
    printf("%016" PRIx64 "\n", g_digest);
    return 0;
}
