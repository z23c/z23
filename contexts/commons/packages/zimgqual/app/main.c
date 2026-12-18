/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zimgqual/zimgqual.h"

#include <math.h>
#include <stdio.h>
#include <string.h>

static int near(double a, double b, double tol)
{
    return fabs(a - b) <= tol;
}

static void fill_u8(uint8_t *p, uint32_t n, uint8_t v)
{
    uint32_t i;

    for (i = 0; i < n; i++)
        p[i] = v;
}

static int prove_identical(void)
{
    static uint8_t a[16 * 16 * 4], b[16 * 16 * 4];
    ziq_image ta = { a, 16, 16, ZIQ_RGBA8 };
    ziq_image tb = { b, 16, 16, ZIQ_RGBA8 };
    ziq_error e;
    ziq_ssim s;

    fill_u8(a, sizeof a, 90);
    memcpy(b, a, sizeof a);
    if (ziq_error_measure(&ta, &tb, NULL, &e) != ZIQ_OK)
        return 1;
    if (e.rmse != 0.0 || !isinf(e.psnr_db))
        return 1;
    if (ziq_ssim_measure(&ta, &tb, NULL, NULL, &s) != ZIQ_OK)
        return 1;
    if (s.ssim != 1.0 || s.min_window_ssim != 1.0)
        return 1;
    printf("identical rmse=0 psnr=inf ssim=1 min=1\n");
    return 0;
}

static int prove_shift10(void)
{
    static uint8_t a[16 * 16 * 4], b[16 * 16 * 4];
    ziq_image ta = { a, 16, 16, ZIQ_RGBA8 };
    ziq_image tb = { b, 16, 16, ZIQ_RGBA8 };
    ziq_error e;
    double want = 20.0 * log10(255.0 / 10.0);

    fill_u8(a, sizeof a, 40);
    fill_u8(b, sizeof b, 50);
    if (ziq_error_measure(&ta, &tb, NULL, &e) != ZIQ_OK)
        return 1;
    if (!near(e.rmse, 10.0, 1e-12) || !near(e.psnr_db, want, 1e-12))
        return 1;
    if (!near(e.psnr_db, 28.1308, 1e-4))
        return 1;
    printf("shift10 rmse=%.3f psnr=%.4f\n", e.rmse, e.psnr_db);
    return 0;
}

static int prove_local(void)
{
    enum { N = 64 };
    static uint8_t a[N * N * 4], b[N * N * 4], heat[N * N * 3];
    ziq_image ta = { a, N, N, ZIQ_RGBA8 };
    ziq_image tb = { b, N, N, ZIQ_RGBA8 };
    ziq_roi roi = { 0, 0, 8, 8 };
    ziq_gate gate = { 0.5, 20.0, 50.0, 255.0 };
    ziq_report rep;
    ziq_error roi_err;
    uint32_t y, x;
    double global_psnr, min_ssim;

    for (y = 0; y < N; y++) {
        for (x = 0; x < N; x++) {
            uint8_t v = ((x + y) & 1u) ? 132 : 124;
            size_t i = ((size_t)y * N + x) * 4u;
            b[i] = a[i] = v;
            b[i + 1] = a[i + 1] = v;
            b[i + 2] = a[i + 2] = v;
            b[i + 3] = a[i + 3] = 255;
        }
    }
    for (y = 0; y < 8; y++) {
        for (x = 0; x < 8; x++) {
            size_t i = ((size_t)y * N + x) * 4u;
            a[i] = a[i + 1] = a[i + 2] = 128;
        }
    }
    if (ziq_qualify(&ta, &tb, NULL, NULL, &gate, 16.0, heat, sizeof heat, &rep) != ZIQ_OK)
        return 1;
    global_psnr = rep.error.psnr_db;
    min_ssim = rep.ssim.min_window_ssim;
    if (!(global_psnr > 50.0) || !(min_ssim < 0.9))
        return 1;
    if (ziq_error_measure(&ta, &tb, &roi, &roi_err) != ZIQ_OK)
        return 1;
    if (!(roi_err.rmse > 3.0))
        return 1;
    printf("local psnr=%.2f min_ssim=%.4f roi_rmse=%.3f\n",
           global_psnr, min_ssim, roi_err.rmse);
    return 0;
}

int main(void)
{
    if (prove_identical() || prove_shift10() || prove_local()) {
        fprintf(stderr, "zimgqual app failed\n");
        return 1;
    }
    printf("zimgqual ok\n");
    return 0;
}
