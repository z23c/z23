/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zweathering/zweathering.h"

#include <math.h>
#include <stdio.h>
#include <string.h>

enum { TW = 64, TH = 64, TN = 64 * 64 };

static float g_a[TN], g_b[TN], g_c[TN], g_d[TN];

static int bits_differ(float a, float b) {
    uint32_t ua, ub;
    memcpy(&ua, &a, sizeof ua);
    memcpy(&ub, &b, sizeof ub);
    return ua != ub;
}

static int expect_int(int got, int want, const char *what) {
    if (got != want) {
        fprintf(stderr, "FAIL %s got %d want %d\n", what, got, want);
        return 1;
    }
    return 0;
}

static int expect_unit(const float *p, uint32_t n, const char *what) {
    uint32_t i;
    for (i = 0; i < n; i++) {
        if (p[i] != p[i] || p[i] < 0.0f || p[i] > 1.0f) {
            fprintf(stderr, "FAIL %s range at %u\n", what, i);
            return 1;
        }
    }
    return 0;
}

static int expect_same(const float *a, const float *b, uint32_t n, const char *what) {
    uint32_t i;
    for (i = 0; i < n; i++) {
        if (bits_differ(a[i], b[i])) {
            fprintf(stderr, "FAIL %s bit mismatch at %u\n", what, i);
            return 1;
        }
    }
    return 0;
}

static int expect_shift(const float *base, const float *shifted, int axis) {
    uint32_t y, x;
    for (y = 0; y < TH; y++) {
        for (x = 0; x < TW; x++) {
            uint32_t sx = axis == 0 ? (x + 1u) % TW : x;
            uint32_t sy = axis == 0 ? y : (y + 1u) % TH;
            if (bits_differ(base[(size_t)sy * TW + sx], shifted[(size_t)y * TW + x])) {
                fprintf(stderr, "FAIL toroidal shift axis %d\n", axis);
                return 1;
            }
        }
    }
    return 0;
}

static ZwthCrackParams crack_params(uint64_t seed, float ou, float ov) {
    ZwthCrackParams p;
    p.seed = seed;
    p.cells = 8;
    p.crack_width = 0.62f;
    p.jaggedness = 0.35f;
    p.depth = 0.80f;
    p.origin_u = ou;
    p.origin_v = ov;
    return p;
}

static int test_cracks(void) {
    ZwthCrackParams a = crack_params(42, 0.0f, 0.0f);
    ZwthCrackParams bx = crack_params(42, 1.0f / (float)TW, 0.0f);
    ZwthCrackParams by = crack_params(42, 0.0f, 1.0f / (float)TH);
    ZwthCrackParams bp = crack_params(42, 1.0f, 0.0f);
    uint32_t i, hot = 0;
    double frac;
    if (expect_int(zwth_cracks(&a, TW, TH, g_a), ZWTH_OK, "cracks")) return 1;
    if (expect_unit(g_a, TN, "cracks")) return 1;
    for (i = 0; i < TN; i++) {
        if (g_a[i] > 0.5f) hot++;
    }
    frac = (double)hot / (double)TN;
    if (frac <= 0.02 || frac >= 0.60) {
        fprintf(stderr, "FAIL crack coverage %g\n", frac);
        return 1;
    }
    if (expect_int(zwth_cracks(&bx, TW, TH, g_b), ZWTH_OK, "shiftx")) return 1;
    if (expect_shift(g_a, g_b, 0)) return 1;
    if (expect_int(zwth_cracks(&by, TW, TH, g_b), ZWTH_OK, "shifty")) return 1;
    if (expect_shift(g_a, g_b, 1)) return 1;
    if (expect_int(zwth_cracks(&bp, TW, TH, g_b), ZWTH_OK, "period")) return 1;
    return expect_same(g_a, g_b, TN, "period");
}

static ZwthStainParams stain_params(uint64_t seed) {
    ZwthStainParams p;
    p.seed = seed;
    p.gravity = 0.90f;
    p.streak = 1.0f;
    p.moisture_gain = 1.0f;
    p.crevice_gain = 1.0f;
    p.scratch_length = 0.22f;
    p.scratch_width = 0.035f;
    p.scratch_angle = 0.45f;
    p.scratch_count = 20;
    return p;
}

static double pair_corr(const float *m, uint32_t dx, uint32_t dy) {
    double sa = 0, sb = 0, saa = 0, sbb = 0, sab = 0, n = 0, ma, mb, va, vb;
    uint32_t y, x;
    for (y = 0; y < TH; y++) {
        for (x = 0; x < TW; x++) {
            double a = (double)m[(size_t)y * TW + x];
            double b = (double)m[(size_t)((y + dy) % TH) * TW + (x + dx) % TW];
            sa += a; sb += b; saa += a * a; sbb += b * b; sab += a * b; n += 1.0;
        }
    }
    ma = sa / n; mb = sb / n;
    va = saa / n - ma * ma; vb = sbb / n - mb * mb;
    if (va < 1.0e-12 || vb < 1.0e-12) return 0.0;
    return (sab / n - ma * mb) / sqrt(va * vb);
}

static int test_stains(void) {
    ZwthStainParams p = stain_params(11);
    uint32_t i;
    double vert, horiz;
    for (i = 0; i < TN; i++) {
        float u = ((float)(i % TW) + 0.5f) / (float)TW;
        float v = ((float)(i / TW) + 0.5f) / (float)TH;
        g_c[i] = 0.25f + 0.65f * (0.5f + 0.5f * sinf(u * 18.8495559f)) * (1.0f - 0.15f * v);
    }
    if (expect_int(zwth_water_stains(&p, g_c, TW, TH, g_a), ZWTH_OK, "stains")) return 1;
    if (expect_unit(g_a, TN, "stains")) return 1;
    vert = pair_corr(g_a, 0, 1);
    horiz = pair_corr(g_a, 1, 0);
    if (!(vert > horiz)) {
        fprintf(stderr, "FAIL stain autocorr vert %g horiz %g\n", vert, horiz);
        return 1;
    }
    return 0;
}

static int test_rust(void) {
    ZwthStainParams p = stain_params(3);
    uint32_t i, nh = 0, nl = 0;
    double hi = 0, lo = 0;
    for (i = 0; i < TN; i++) {
        float hi_side = i < TN / 2u ? 1.0f : 0.0f;
        g_a[i] = hi_side; g_b[i] = 1.0f - hi_side; g_c[i] = hi_side;
    }
    if (expect_int(zwth_rust(&p, g_a, g_b, g_c, TW, TH, g_d), ZWTH_OK, "rust")) return 1;
    if (expect_unit(g_d, TN, "rust")) return 1;
    for (i = 0; i < TN; i++) {
        if (i < TN / 2u) { hi += (double)g_d[i]; nh++; }
        else { lo += (double)g_d[i]; nl++; }
    }
    if (!(hi / (double)nh > lo / (double)nl + 0.4)) {
        fputs("FAIL rust concentration\n", stderr);
        return 1;
    }
    return 0;
}

static int test_scratches(void) {
    ZwthStainParams p = stain_params(9);
    uint32_t i;
    int hit = 0;
    if (expect_int(zwth_scratches(&p, TW, TH, g_a), ZWTH_OK, "scratch")) return 1;
    if (expect_unit(g_a, TN, "scratch")) return 1;
    for (i = 0; i < TN; i++) {
        if (g_a[i] > 0.5f) hit = 1;
    }
    if (!hit) { fputs("FAIL scratches empty\n", stderr); return 1; }
    return 0;
}

static void paint(float *rgb, float *rough, float *metal, float *normal, float *mask,
                  uint32_t n, float rv, float mv) {
    uint32_t i;
    for (i = 0; i < n; i++) {
        rgb[i * 3u] = rgb[i * 3u + 1u] = rgb[i * 3u + 2u] = 0.80f;
        rough[i] = rv; metal[i] = mv; mask[i] = 0.0f;
        normal[i * 3u] = normal[i * 3u + 1u] = 0.0f;
        normal[i * 3u + 2u] = 1.0f;
    }
}

static int pbr_bad(const float *rough, const float *metal, const float *normal, uint32_t n) {
    uint32_t i;
    for (i = 0; i < n; i++) {
        float x = normal[i * 3u], y = normal[i * 3u + 1u], z = normal[i * 3u + 2u];
        float len = sqrtf(x * x + y * y + z * z);
        if (rough[i] < 0.04f || rough[i] > 1.0f || metal[i] < 0.0f || metal[i] > 1.0f)
            return 1;
        if (x != x || y != y || z != z || fabsf(len - 1.0f) >= 1.0e-5f) return 1;
    }
    return 0;
}

static int test_pbr(void) {
    float in_a[12], in_r[4], in_m[4], in_n[12], masks[16];
    float out_a[12], out_r[4], out_m[4], out_n[12];
    uint8_t dig[ZWTH_DIGEST_BYTES];
    ZwthPbrIn in;
    ZwthPbrOut out;
    in.albedo = in_a; in.roughness = in_r; in.metallic = in_m; in.normal = in_n;
    in.cracks = masks; in.stains = masks + 4; in.rust = masks + 8; in.scratches = masks + 12;
    in.width = 4; in.height = 1;
    out.albedo = out_a; out.roughness = out_r; out.metallic = out_m; out.normal = out_n;
    out.width = 4; out.height = 1;
    paint(in_a, in_r, in_m, in_n, masks, 4u, 0.50f, 0.0f);
    paint(in_a, in_r, in_m, in_n, masks + 4, 4u, 0.50f, 0.0f);
    paint(in_a, in_r, in_m, in_n, masks + 8, 4u, 0.50f, 0.0f);
    paint(in_a, in_r, in_m, in_n, masks + 12, 4u, 0.50f, 0.0f);
    masks[1] = masks[2] = 1.0f;
    masks[4] = masks[5] = masks[6] = masks[7] = 1.0f;
    if (expect_int(zwth_compose(&in, &out, dig), ZWTH_OK, "compose wet")) return 1;
    if (expect_unit(out_a, 12u, "albedo") || pbr_bad(out_r, out_m, out_n, 4u)) return 1;
    if (!(out_a[3] < 0.80f && out_r[0] < 0.50f && out_n[3] != 0.0f)) return 1;
    paint(in_a, in_r, in_m, in_n, masks, 4u, 0.20f, 1.0f);
    paint(in_a, in_r, in_m, in_n, masks + 4, 4u, 0.20f, 1.0f);
    paint(in_a, in_r, in_m, in_n, masks + 8, 4u, 0.20f, 1.0f);
    masks[8] = masks[9] = masks[10] = masks[11] = 1.0f;
    if (expect_int(zwth_compose(&in, &out, dig), ZWTH_OK, "compose rust")) return 1;
    if (pbr_bad(out_r, out_m, out_n, 4u)) return 1;
    if (!(out_m[0] < 0.20f && out_r[0] > 0.20f)) return 1;
    return 0;
}

static int test_digest(void) {
    ZwthCrackParams a = crack_params(7, 0.0f, 0.0f);
    ZwthCrackParams b = crack_params(8, 0.0f, 0.0f);
    uint8_t d0[ZWTH_DIGEST_BYTES], d1[ZWTH_DIGEST_BYTES];
    if (expect_int(zwth_cracks(&a, TW, TH, g_a), ZWTH_OK, "dig a")) return 1;
    if (expect_int(zwth_cracks(&a, TW, TH, g_b), ZWTH_OK, "dig a2")) return 1;
    if (expect_same(g_a, g_b, TN, "same seed image")) return 1;
    if (expect_int(zwth_digest(g_a, sizeof g_a, d0), ZWTH_OK, "digest")) return 1;
    if (expect_int(zwth_digest(g_b, sizeof g_b, d1), ZWTH_OK, "digest2")) return 1;
    if (memcmp(d0, d1, sizeof d0) != 0) return 1;
    if (expect_int(zwth_cracks(&b, TW, TH, g_b), ZWTH_OK, "dig b")) return 1;
    if (expect_int(zwth_digest(g_b, sizeof g_b, d1), ZWTH_OK, "digest b")) return 1;
    if (memcmp(d0, d1, sizeof d0) == 0) {
        fputs("FAIL different seeds matched\n", stderr);
        return 1;
    }
    return 0;
}

static int test_rejects(void) {
    ZwthCrackParams cp = crack_params(1, 0.0f, 0.0f);
    ZwthStainParams sp = stain_params(1);
    float albedo[3] = {1.0f, 1.0f, 1.0f};
    float rough = 0.4f, metal = 0.2f, one = 1.0f;
    float normal[3] = {0.0f, 0.0f, 1.0f};
    float out_a[3], out_r, out_m, out_n[3];
    uint8_t dig[ZWTH_DIGEST_BYTES], bits[4] = {0x00, 0x00, 0xc0, 0x7f};
    ZwthPbrIn in;
    ZwthPbrOut out;
    if (expect_int(zwth_cracks(&cp, 0, 8, g_a), ZWTH_ERR_DIM, "dim")) return 1;
    in.albedo = albedo; in.roughness = &rough; in.metallic = &metal; in.normal = normal;
    in.cracks = in.stains = in.rust = in.scratches = &one;
    in.width = 1; in.height = 1;
    out.albedo = out_a; out.roughness = &out_r; out.metallic = &out_m; out.normal = out_n;
    out.width = 1; out.height = 1;
    memcpy(&albedo[0], bits, 4);
    if (expect_int(zwth_compose(&in, &out, dig), ZWTH_ERR_RANGE, "nan")) return 1;
    albedo[0] = 1.5f;
    if (expect_int(zwth_compose(&in, &out, dig), ZWTH_ERR_RANGE, "range")) return 1;
    albedo[0] = 1.0f;
    out.albedo = albedo;
    if (expect_int(zwth_compose(&in, &out, dig), ZWTH_ERR_ALIAS, "alias")) return 1;
    out.albedo = out_a;
    in.width = 0;
    if (expect_int(zwth_compose(&in, &out, dig), ZWTH_ERR_DIM, "pbr dim")) return 1;
    return expect_int(zwth_water_stains(&sp, 0, 4, 4, g_a), ZWTH_ERR_ARG, "null height");
}

int main(void) {
    if (test_cracks() || test_stains() || test_rust() || test_scratches()) return 1;
    if (test_pbr() || test_digest() || test_rejects()) return 1;
    fputs("zweathering tests ok\n", stdout);
    return 0;
}
