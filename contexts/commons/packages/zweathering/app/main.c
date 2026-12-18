/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zweathering/zweathering.h"

#include <stdio.h>

enum { AW = 16, AH = 16, AN = 16 * 16 };

static int bounds_ok(const float *mask, uint32_t n)
{
    uint32_t i;
    for (i = 0; i < n; i++) {
        if (mask[i] != mask[i] || mask[i] < 0.0f || mask[i] > 1.0f)
            return 0;
    }
    return 1;
}

static void fill_height(float *h)
{
    uint32_t y;
    for (y = 0; y < AH; y++) {
        uint32_t x;
        for (x = 0; x < AW; x++) {
            float u = ((float)x + 0.5f) / (float)AW;
            float v = ((float)y + 0.5f) / (float)AH;
            h[(size_t)y * AW + x] = 0.30f + 0.50f * u * (1.0f - 0.40f * v);
        }
    }
}

static int run_masks(float *cracks, float *stain, float *rust, float *scratch)
{
    ZwthCrackParams cp;
    ZwthStainParams sp;
    float height[AN];
    float ao[AN];
    float curv[AN];
    uint32_t i;
    cp.seed = 5;
    cp.cells = 6;
    cp.crack_width = 0.55f;
    cp.jaggedness = 0.30f;
    cp.depth = 0.70f;
    cp.origin_u = 0.0f;
    cp.origin_v = 0.0f;
    sp.seed = 5;
    sp.gravity = 0.80f;
    sp.streak = 0.90f;
    sp.moisture_gain = 0.70f;
    sp.crevice_gain = 0.80f;
    sp.scratch_length = 0.20f;
    sp.scratch_width = 0.04f;
    sp.scratch_angle = 0.30f;
    sp.scratch_count = 12;
    fill_height(height);
    for (i = 0; i < AN; i++) {
        ao[i] = 1.0f - height[i];
        curv[i] = height[i];
    }
    if (zwth_cracks(&cp, AW, AH, cracks) != ZWTH_OK)
        return 0;
    if (zwth_water_stains(&sp, height, AW, AH, stain) != ZWTH_OK)
        return 0;
    if (zwth_rust(&sp, stain, ao, curv, AW, AH, rust) != ZWTH_OK)
        return 0;
    if (zwth_scratches(&sp, AW, AH, scratch) != ZWTH_OK)
        return 0;
    return bounds_ok(cracks, AN) && bounds_ok(stain, AN) && bounds_ok(rust, AN) &&
           bounds_ok(scratch, AN);
}

static int run_compose(const float *cracks, const float *stain, const float *rust,
                       const float *scratch, uint8_t digest[ZWTH_DIGEST_BYTES])
{
    float in_a[AN * 3], in_r[AN], in_m[AN], in_n[AN * 3];
    float out_a[AN * 3], out_r[AN], out_m[AN], out_n[AN * 3];
    ZwthPbrIn in;
    ZwthPbrOut out;
    uint32_t i;
    for (i = 0; i < AN; i++) {
        in_a[i * 3u] = 0.60f;
        in_a[i * 3u + 1u] = 0.58f;
        in_a[i * 3u + 2u] = 0.52f;
        in_r[i] = 0.45f;
        in_m[i] = 0.15f;
        in_n[i * 3u] = 0.0f;
        in_n[i * 3u + 1u] = 0.0f;
        in_n[i * 3u + 2u] = 1.0f;
    }
    in.albedo = in_a;
    in.roughness = in_r;
    in.metallic = in_m;
    in.normal = in_n;
    in.cracks = cracks;
    in.stains = stain;
    in.rust = rust;
    in.scratches = scratch;
    in.width = AW;
    in.height = AH;
    out.albedo = out_a;
    out.roughness = out_r;
    out.metallic = out_m;
    out.normal = out_n;
    out.width = AW;
    out.height = AH;
    return zwth_compose(&in, &out, digest) == ZWTH_OK &&
           bounds_ok(out_a, AN * 3u) && bounds_ok(out_r, AN) && bounds_ok(out_m, AN);
}

int main(void)
{
    float cracks[AN], stain[AN], rust[AN], scratch[AN];
    uint8_t digest[ZWTH_DIGEST_BYTES];
    uint32_t i;
    if (!run_masks(cracks, stain, rust, scratch))
        return 1;
    if (!run_compose(cracks, stain, rust, scratch, digest))
        return 1;
    fputs("zweathering ", stdout);
    for (i = 0; i < 8u; i++)
        printf("%02x", digest[i]);
    fputs("\n", stdout);
    return 0;
}
