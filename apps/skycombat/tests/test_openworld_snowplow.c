/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
/* purpose: Automated Project Snowplow acceptance scenario, persistence, mass conservation, and zvisualregress frame regression test. */
#include "sky_combat/openworld_snowplow.h"
#include "base/serialize_le.h"
#include "zvisualregress/zvisualregress.h"

#include <inttypes.h>
#include <math.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_failures = 0;

static void check_cond(bool ok, const char *expr, int line)
{
    if (!ok) {
        fprintf(stderr, "FAIL line %d: %s\n", line, expr);
        g_failures++;
    }
}

#define CHECK(expr) check_cond((expr), #expr, __LINE__)

static void test_24_truck_nodes(void)
{
    static const char *const expected[SP_NODE_COUNT] = {
        "Chassis", "Cab",
        "Wheel_FL", "Wheel_FR", "Wheel_ML", "Wheel_MR", "Wheel_RL", "Wheel_RR",
        "Blade_Pivot", "Blade_Lift", "Blade_Angle",
        "Hydraulic_L", "Hydraulic_R",
        "Salt_Hopper", "Salt_Spreader",
        "Steering_Wheel", "Wiper_L", "Wiper_R",
        "Beacon_L", "Beacon_R", "Headlight_L", "Headlight_R",
        "Driver_Seat", "Camera_Cabin",
    };
    CHECK(SP_NODE_COUNT == 24);
    for (int i = 0; i < SP_NODE_COUNT; ++i) {
        CHECK(strcmp(sp_truck_node_name((enum sp_truck_node)i), expected[i]) == 0);
    }
}

static uint8_t clamp_u8(float v)
{
    if (v <= 0.0f) return 0;
    if (v >= 255.0f) return 255;
    return (uint8_t)v;
}

static void render_snowfield_rgba(const struct sp_world *w, uint8_t *rgba)
{
    for (int i = 0; i < SP_GRID_CELLS; ++i) {
        const struct sp_snow_cell *c = &w->cells[i];
        float snow = (c->depth + c->bank) / 0.35f;
        if (snow > 1.0f) snow = 1.0f;
        rgba[i * 4 + 0] = clamp_u8(24.0f + snow * 188.0f + (c->bank > 0.25f ? 28.0f : 0.0f));
        rgba[i * 4 + 1] = clamp_u8(34.0f + snow * 192.0f - c->track * 32.0f);
        rgba[i * 4 + 2] = clamp_u8(54.0f + snow * 195.0f + c->wetness * 35.0f);
        rgba[i * 4 + 3] = 255;
    }
}

static uint8_t *read_whole_file(const char *path, size_t *out_len)
{
    FILE *f = fopen(path, "rb");
    if (!f) return NULL;
    if (fseek(f, 0, SEEK_END) != 0) { fclose(f); return NULL; }
    long sz = ftell(f);
    if (sz < 64 || fseek(f, 0, SEEK_SET) != 0) { fclose(f); return NULL; }
    uint8_t *buf = (uint8_t *)malloc((size_t)sz);
    if (!buf) { fclose(f); return NULL; }
    if (fread(buf, 1, (size_t)sz, f) != (size_t)sz) { free(buf); fclose(f); return NULL; }
    fclose(f);
    *out_len = (size_t)sz;
    return buf;
}

static bool extract_png_idat(const uint8_t *buf, size_t len, uint8_t *idat,
                             size_t *idat_len, size_t *out_w, size_t *out_h)
{
    if (len < 33 || memcmp(buf, "\x89PNG\r\n\x1a\n", 8) != 0) return false;
    size_t pos = 8, acc = 0, w = 0, h = 0;
    bool ihdr_ok = false;
    while (pos + 12 <= len) {
        uint32_t clen = zcl_read_u32_be(buf + pos);
        if (clen > len - pos - 12u) return false;
        if (memcmp(buf + pos + 4, "IHDR", 4) == 0) {
            if (clen != 13u || buf[pos + 16] != 8u || buf[pos + 17] != 6u) return false;
            w = zcl_read_u32_be(buf + pos + 8);
            h = zcl_read_u32_be(buf + pos + 12);
            ihdr_ok = true;
        } else if (memcmp(buf + pos + 4, "IDAT", 4) == 0) {
            if (clen > len - acc) return false;
            memcpy(idat + acc, buf + pos + 8, clen);
            acc += clen;
        }
        pos += 12u + clen;
    }
    *idat_len = acc;
    *out_w = w;
    *out_h = h;
    return ihdr_ok && w > 0 && h > 0 && acc >= 8;
}

static bool inflate_stored_blocks(const uint8_t *idat, size_t idat_len,
                                  uint8_t *raw, size_t raw_need)
{
    if (idat_len < 6u) return false;
    size_t ip = 2, rp = 0;
    while (ip + 5 <= idat_len && rp < raw_need) {
        uint8_t hdr = idat[ip++];
        if ((hdr & 0x06u) != 0u) return false;
        uint16_t blen = zcl_read_u16_le(idat + ip);
        uint16_t nlen = zcl_read_u16_le(idat + ip + 2);
        ip += 4;
        if ((uint16_t)(blen ^ nlen) != 0xffffu) return false;
        if (blen > idat_len - ip || blen > raw_need - rp) return false;
        memcpy(raw + rp, idat + ip, blen);
        ip += blen;
        rp += blen;
        if (hdr & 0x01u) break;
    }
    return rp == raw_need;
}

static bool decode_stored_png_rgba(const char *path, uint8_t **out_rgba,
                                   size_t *out_w, size_t *out_h)
{
    size_t flen = 0, idat_len = 0, w = 0, h = 0;
    uint8_t *buf = read_whole_file(path, &flen);
    if (!buf) return false;
    uint8_t *idat = (uint8_t *)malloc(flen);
    bool ok = idat && extract_png_idat(buf, flen, idat, &idat_len, &w, &h);
    free(buf);
    if (!ok || w > 16384u || h > 16384u ||
        w > (SIZE_MAX - 1u) / 4u || h > SIZE_MAX / (w * 4u + 1u)) {
        free(idat);
        return false;
    }

    size_t stride = w * 4u + 1u;
    uint8_t *raw = (uint8_t *)malloc(stride * h);
    uint8_t *rgba = (uint8_t *)malloc(w * h * 4u);
    ok = raw && rgba && inflate_stored_blocks(idat, idat_len, raw, stride * h);
    free(idat);
    for (size_t y = 0; ok && y < h; ++y) {
        if (raw[y * stride] != 0u) ok = false;
        else memcpy(rgba + y * w * 4u, raw + y * stride + 1u, w * 4u);
    }
    free(raw);
    if (!ok) { free(rgba); return false; }
    *out_rgba = rgba;
    *out_w = w;
    *out_h = h;
    return true;
}

static void check_shot_pixels(const char *name, const uint8_t *rgba, size_t w, size_t h)
{
    size_t non_black = 0, warm = 0, cool = 0;
    double luma_sum = 0.0;
    for (size_t p = 0; p < w * h; ++p) {
        uint8_t r = rgba[p * 4 + 0];
        uint8_t g = rgba[p * 4 + 1];
        uint8_t b = rgba[p * 4 + 2];
        double l = 0.2126 * r + 0.7152 * g + 0.0722 * b;
        luma_sum += l;
        if (l > 8.0) non_black++;
        if (r > b + 28 && r > 120) warm++;
        if (b > r + 15 && b > 45) cool++;
    }
    double mean_luma = luma_sum / (double)(w * h);
    double cov = (double)non_black / (double)(w * h);
    printf("SHOT_STATS %s %zux%zu mean_luma=%.1f non_black=%.3f warm_px=%zu cool_px=%zu\n",
           name, w, h, mean_luma, cov, warm, cool);
    CHECK(mean_luma > 18.0 && mean_luma < 220.0);
    CHECK(cov > 0.85);
    CHECK(warm > 1500u && cool > 25000u);
}

static void verify_rendered_png_dir(const char *dir)
{
    static const char *const names[4] = {
        "01_blue_hour_downtown.png",
        "02_snowplow_pushing_banks.png",
        "03_cabin_first_person.png",
        "04_cleared_road_and_banks.png",
    };
    uint8_t *imgs[4] = {0};
    zvr_frame frames[4] = {0};
    int loaded = 0;
    for (int i = 0; i < 4; ++i) {
        char path[512];
        snprintf(path, sizeof(path), "%s/%s", dir, names[i]);
        size_t w = 0, h = 0;
        bool ok = decode_stored_png_rgba(path, &imgs[i], &w, &h);
        CHECK(ok && w == 1280u && h == 720u);
        if (!ok) continue;
        loaded++;
        frames[i] = (zvr_frame){.data = imgs[i], .width = w, .height = h, .size = w * h * 4u};
        check_shot_pixels(names[i], imgs[i], w, h);
    }
    if (loaded == 4) {
        zvr_thresholds self_th = {.min_psnr_db = 40.0, .min_ssim = 0.99,
                                  .max_failed_fraction = 0.0, .max_abs_diff = 0, .per_pixel_tol = 0};
        zvr_frame_report rep = {0}, diff_rep = {0};
        CHECK(zvr_compare_frame(&frames[1], &frames[1], NULL, 0, &self_th, NULL, 0, &rep) == ZCONTRACT_OK);
        CHECK(rep.passed && rep.ssim >= 0.999);
        CHECK(zvr_compare_frame(&frames[0], &frames[1], NULL, 0, &self_th, NULL, 0, &diff_rep) == ZCONTRACT_OK);
        CHECK(!diff_rep.passed && diff_rep.mse > 25.0);
        zvr_temporal_thresholds tth = {.max_temporal_jump = 255.0, .max_flicker = 255.0};
        zvr_sequence_report srep = {0};
        CHECK(zvr_analyze_sequence(frames, 4, &tth, &srep) == ZCONTRACT_OK);
        printf("ZVR_REAL_GPU self_ssim=%.4f cross_shot_mse=%.1f seq_mean_delta=%.2f\n",
               rep.ssim, diff_rep.mse, srep.mean_temporal_delta);
    }
    for (int i = 0; i < 4; ++i) free(imgs[i]);
}

static void verify_reload_and_zvr(const struct sp_world *w, const char *save_path,
                                  const uint8_t *snap_before, const uint8_t *snap_mid,
                                  const uint8_t *snap_after)
{
    struct sp_world *w2 = (struct sp_world *)calloc(1u, sizeof(*w2));
    uint8_t *snap_reload = (uint8_t *)malloc(SP_GRID_CELLS * 4u);
    CHECK(w2 && snap_reload);
    if (!w2 || !snap_reload) { free(w2); free(snap_reload); return; }

    sp_world_init(w2);
    CHECK(sp_world_load(w2, save_path));
    CHECK(sp_world_snow_digest(w2) == sp_world_snow_digest(w));
    render_snowfield_rgba(w2, snap_reload);

    zvr_frame fb = {snap_before, SP_GRID_N, SP_GRID_N, SP_GRID_CELLS * 4u};
    zvr_frame fm = {snap_mid, SP_GRID_N, SP_GRID_N, SP_GRID_CELLS * 4u};
    zvr_frame fa = {snap_after, SP_GRID_N, SP_GRID_N, SP_GRID_CELLS * 4u};
    zvr_frame fr = {snap_reload, SP_GRID_N, SP_GRID_N, SP_GRID_CELLS * 4u};
    zvr_thresholds exact = {.min_psnr_db = 40.0, .min_ssim = 0.999,
                            .max_failed_fraction = 0.0, .max_abs_diff = 0, .per_pixel_tol = 0};
    zvr_frame_report r_eq = {0}, r_diff = {0};
    CHECK(zvr_compare_frame(&fa, &fr, NULL, 0, &exact, NULL, 0, &r_eq) == ZCONTRACT_OK);
    CHECK(r_eq.passed && r_eq.ssim >= 0.9999);
    CHECK(zvr_compare_frame(&fb, &fa, NULL, 0, &exact, NULL, 0, &r_diff) == ZCONTRACT_OK);
    CHECK(!r_diff.passed && r_diff.failed_pixel_count > 300u);

    zvr_frame seq[3] = {fb, fm, fa};
    zvr_temporal_thresholds tth = {.max_temporal_jump = 255.0, .max_flicker = 255.0};
    zvr_sequence_report srep = {0};
    CHECK(zvr_analyze_sequence(seq, 3, &tth, &srep) == ZCONTRACT_OK);
    CHECK(srep.mean_temporal_delta > 0.5);
    free(snap_reload);
    free(w2);
}

static void check_acceptance_metrics(const struct sp_world *w)
{
    CHECK(w->stage == SP_STAGE_COMPLETE);
    CHECK(w->metrics.all_stages_passed);
    CHECK(w->metrics.cleared_road_m >= 500.0f);
    CHECK(w->metrics.mass_error_ratio < 0.001);
    CHECK(w->metrics.cleared_cells > 250u);
    CHECK(w->metrics.bank_cells > 60u);
    CHECK(w->metrics.max_bank_height_m >= 0.35f);
    CHECK(w->metrics.tire_track_cells > 150u);
    CHECK(w->metrics.leave_return_verified);
    CHECK(w->metrics.save_reload_verified);
    CHECK(!w->player.in_truck);
}

static void test_full_acceptance_scenario(void)
{
    struct sp_world *w = (struct sp_world *)calloc(1u, sizeof(*w));
    uint8_t *snap_before = (uint8_t *)malloc(SP_GRID_CELLS * 4u);
    uint8_t *snap_mid = (uint8_t *)malloc(SP_GRID_CELLS * 4u);
    uint8_t *snap_after = (uint8_t *)malloc(SP_GRID_CELLS * 4u);
    CHECK(w && snap_before && snap_mid && snap_after);
    if (!w || !snap_before || !snap_mid || !snap_after) {
        free(w); free(snap_before); free(snap_mid); free(snap_after);
        return;
    }
    sp_world_init(w);
    CHECK(w->player.in_house && !w->player.in_truck);

    const char *td = getenv("TMPDIR");
    if (!td || !td[0]) td = ".";
    char save_path[512];
    snprintf(save_path, sizeof(save_path), "%s/z23_snowplow_test_save.bin", td);
    render_snowfield_rgba(w, snap_before);

    bool got_mid = false;
    for (uint32_t i = 0; i < 6000u && w->stage != SP_STAGE_COMPLETE; ++i) {
        struct sp_input in = sp_demo_autopilot(w, save_path);
        sp_world_step(w, in, 1.0f / 60.0f);
        if (!got_mid && w->truck.distance_plowed_m >= 260.0f) {
            render_snowfield_rgba(w, snap_mid);
            got_mid = true;
        }
    }
    sp_world_update_metrics(w);
    render_snowfield_rgba(w, snap_after);
    check_acceptance_metrics(w);
    verify_reload_and_zvr(w, save_path, snap_before, snap_mid, snap_after);
    remove(save_path);

    printf("SNOWPLOW_ACCEPTANCE plowed_m=%.1f cleared=%" PRIu32 " banks=%" PRIu32
           " tracks=%" PRIu32 " max_bank=%.2f mass_err=%.7f\n",
           w->metrics.cleared_road_m, w->metrics.cleared_cells,
           w->metrics.bank_cells, w->metrics.tire_track_cells,
           w->metrics.max_bank_height_m, w->metrics.mass_error_ratio);
    free(snap_before);
    free(snap_mid);
    free(snap_after);
    free(w);
}

static uint64_t fnv1a_buf(const uint8_t *p, size_t n)
{
    uint64_t h = UINT64_C(0xcbf29ce484222325);
    for (size_t i = 0; i < n; ++i)
        h = (h ^ p[i]) * UINT64_C(0x100000001b3);
    return h;
}

static bool write_raw_file(const char *path, const uint8_t *buf, size_t len)
{
    FILE *f = fopen(path, "wb");
    if (!f) return false;
    bool ok = fwrite(buf, 1, len, f) == len;
    if (fclose(f) != 0) ok = false;
    return ok;
}

static void put_f32_bytes(uint8_t *p, float v)
{
    uint32_t bits = 0;
    memcpy(&bits, &v, sizeof(bits));
    zcl_write_u32_le(p, bits);
}

static void assert_load_fails_atomically(struct sp_world *w, const struct sp_world *orig,
                                         const char *path, const uint8_t *buf, size_t len)
{
    CHECK(write_raw_file(path, buf, len));
    CHECK(!sp_world_load(w, path));
    CHECK(memcmp(w->cells, orig->cells, sizeof(w->cells)) == 0);
    CHECK(memcmp(&w->truck, &orig->truck, sizeof(w->truck)) == 0);
    CHECK(memcmp(&w->player, &orig->player, sizeof(w->player)) == 0);
}

static void check_rehashed_mutation(struct sp_world *w, const struct sp_world *orig,
                                    const char *path, const uint8_t *valid, size_t vlen,
                                    size_t offset, const uint8_t *patch, size_t plen)
{
    uint8_t *mut = (uint8_t *)malloc(vlen);
    CHECK(mut != NULL);
    if (!mut) return;
    memcpy(mut, valid, vlen);
    memcpy(mut + offset, patch, plen);
    uint64_t h = fnv1a_buf(mut, vlen - 8u);
    zcl_write_u64_le(mut + vlen - 8u, h);
    assert_load_fails_atomically(w, orig, path, mut, vlen);
    free(mut);
}

static void test_persistence_negative_cases(void)
{
    struct sp_world *w = (struct sp_world *)calloc(1u, sizeof(*w));
    struct sp_world *orig = (struct sp_world *)calloc(1u, sizeof(*orig));
    CHECK(w && orig);
    if (!w || !orig) { free(w); free(orig); return; }
    sp_world_init(w);
    w->cells[17].depth = 0.05f;
    w->cells[17].bank = 0.42f;

    const char *td = getenv("TMPDIR");
    if (!td || !td[0]) td = ".";
    char path[512];
    snprintf(path, sizeof(path), "%s/z23_snowplow_neg_save.bin", td);
    CHECK(sp_world_save(w, path));

    /* Distinct sentinel state in w so any partial write before failure is caught. */
    w->cells[0].depth = 0.99f;
    w->cells[0].bank = 0.77f;
    w->cells[17].depth = 0.33f;
    w->truck.x = 12.5f;
    w->player.x = -7.25f;
    memcpy(orig, w, sizeof(*orig));

    size_t vlen = 0;
    uint8_t *valid = read_whole_file(path, &vlen);
    CHECK(valid != NULL && vlen == 76u + (size_t)SP_GRID_CELLS * 17u + 8u);
    if (!valid || vlen < 84u) { free(valid); free(orig); free(w); return; }

    /* 1. Corrupt checksum trailer. */
    uint8_t *mut = (uint8_t *)malloc(vlen + 4u);
    CHECK(mut != NULL);
    if (mut) {
        memcpy(mut, valid, vlen);
        mut[vlen - 1u] ^= 0x01u;
        assert_load_fails_atomically(w, orig, path, mut, vlen);
        /* 2. Truncated file. */
        assert_load_fails_atomically(w, orig, path, valid, vlen - 1u);
        assert_load_fails_atomically(w, orig, path, valid, 32u);
        /* 3. Trailing extra bytes after exact expected size. */
        memcpy(mut, valid, vlen);
        mut[vlen] = 0x5au;
        assert_load_fails_atomically(w, orig, path, mut, vlen + 1u);
        /* 4. Tampered pose without updating checksum. */
        memcpy(mut, valid, vlen);
        mut[16] ^= 0x80u;
        assert_load_fails_atomically(w, orig, path, mut, vlen);
        free(mut);
    }

    /* 5. Bad magic[0], bad magic[7], bad version, bad pose, NaN/OOB cells (with valid checksum). */
    uint8_t bad_b = 'X';
    check_rehashed_mutation(w, orig, path, valid, vlen, 0u, &bad_b, 1u);
    check_rehashed_mutation(w, orig, path, valid, vlen, 7u, &bad_b, 1u);
    uint8_t bad_ver[4];
    zcl_write_u32_le(bad_ver, 2u);
    check_rehashed_mutation(w, orig, path, valid, vlen, 8u, bad_ver, 4u);
    uint8_t bad_f[4];
    put_f32_bytes(bad_f, NAN);
    check_rehashed_mutation(w, orig, path, valid, vlen, 16u, bad_f, 4u);
    check_rehashed_mutation(w, orig, path, valid, vlen, 76u, bad_f, 4u);
    put_f32_bytes(bad_f, -0.25f);
    check_rehashed_mutation(w, orig, path, valid, vlen, 76u + 4u, bad_f, 4u);
    put_f32_bytes(bad_f, 1.50f);
    check_rehashed_mutation(w, orig, path, valid, vlen, 76u + 8u, bad_f, 4u);
    uint8_t bad_surf = 9u;
    check_rehashed_mutation(w, orig, path, valid, vlen, 76u + 16u, &bad_surf, 1u);

    remove(path);
    free(valid);
    free(orig);
    free(w);
}

int main(int argc, char **argv)
{
    test_24_truck_nodes();
    test_persistence_negative_cases();
    test_full_acceptance_scenario();
    if (argc > 1 && argv[1][0]) verify_rendered_png_dir(argv[1]);
    if (g_failures > 0) {
        fprintf(stderr, "test_openworld_snowplow: %d failures\n", g_failures);
        return 1;
    }
    puts("test_openworld_snowplow: PASS");
    return 0;
}
