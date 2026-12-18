/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zdsp/zdsp.h"

#include <math.h>
#include <stdio.h>
#include <string.h>

static const double PI = 3.14159265358979323846;
static const double FS = 48000.0;
enum { N = 1024, BLOCK = 512 };

static int fail(const char *msg)
{
    fprintf(stderr, "zdsp: %s\n", msg);
    return 1;
}

static double tone(double hz, int i)
{
    return sin(2.0 * PI * hz * (double)i / FS);
}

static void fill_pair(struct zdsp_cpx *x)
{
    int i;
    for (i = 0; i < N; i++) {
        x[i].re = tone(440.0, i) + tone(1760.0, i);
        x[i].im = 0.0;
    }
}

static double mag2(struct zdsp_cpx z)
{
    return z.re * z.re + z.im * z.im;
}

static int peaks_ok(const struct zdsp_cpx *x)
{
    if (!(mag2(x[9]) > mag2(x[8])))
        return 0;
    if (!(mag2(x[9]) > mag2(x[10])))
        return 0;
    if (!(mag2(x[38]) > mag2(x[37])))
        return 0;
    if (!(mag2(x[38]) > mag2(x[39])))
        return 0;
    return 1;
}

static int spectrum_ok(void)
{
    struct zdsp_cpx live[N];
    struct zdsp_cpx orig[N];
    double time_e = 0.0;
    double freq_e = 0.0;
    double rel;
    double worst = 0.0;
    int i;
    fill_pair(orig);
    memcpy(live, orig, sizeof orig);
    for (i = 0; i < N; i++)
        time_e += mag2(orig[i]);
    if (zdsp_fft(live, N) != 1)
        return 0;
    if (!peaks_ok(live))
        return 0;
    for (i = 0; i < N; i++)
        freq_e += mag2(live[i]);
    rel = (freq_e / (double)N - time_e) / time_e;
    if (rel < 0.0)
        rel = -rel;
    if (!(rel < 1e-10))
        return 0;
    if (zdsp_ifft(live, N) != 1)
        return 0;
    for (i = 0; i < N; i++) {
        double d = live[i].re - orig[i].re;
        if (d < 0.0)
            d = -d;
        if (d > worst)
            worst = d;
    }
    return worst < 1e-12;
}

static int biquad_ok(int *milli_db)
{
    struct zdsp_biquad bq;
    double db = 0.0;
    double pass = 0.0;
    double stop = 0.0;
    double scaled;
    if (zdsp_biquad_design(&bq, ZDSP_BQ_LPF, 1000.0, 0.7071, 0.0, FS) != 1)
        return 0;
    if (zdsp_biquad_mag_db(&bq, 1000.0, FS, &db) != 1)
        return 0;
    if (zdsp_biquad_mag_db(&bq, 100.0, FS, &pass) != 1)
        return 0;
    if (zdsp_biquad_mag_db(&bq, 10000.0, FS, &stop) != 1)
        return 0;
    if (db < -3.0103 - 0.05 || db > -3.0103 + 0.05)
        return 0;
    if (pass < -0.05 || pass > 0.05)
        return 0;
    if (!(stop < -35.0))
        return 0;
    scaled = db * 1000.0;
    if (scaled >= 0.0)
        *milli_db = (int)(scaled + 0.5);
    else
        *milli_db = (int)(scaled - 0.5);
    return 1;
}

static int graph_ok(void)
{
    struct zdsp_graph g;
    struct zdsp_biquad bq;
    double line[32];
    double in[BLOCK];
    double out[BLOCK];
    int b = -1;
    int d = -1;
    int a = -1;
    int s = -1;
    int i;
    if (zdsp_biquad_design(&bq, ZDSP_BQ_LPF, 1000.0, 0.7071, 0.0, FS) != 1)
        return 0;
    memset(line, 0, sizeof line);
    zdsp_graph_init(&g);
    if (zdsp_graph_add_biquad(&g, -1, &bq, &b) != 1)
        return 0;
    if (zdsp_graph_add_delay(&g, b, line, 8, 0.4, &d) != 1)
        return 0;
    if (zdsp_graph_add_gain(&g, d, 0.5, &a) != 1)
        return 0;
    if (zdsp_graph_prepare(&g) != 1)
        return 0;
    for (i = 0; i < BLOCK; i++)
        in[i] = tone(440.0, i);
    if (zdsp_graph_process(&g, in, out, BLOCK) != 1)
        return 0;
    for (i = 0; i < BLOCK; i++) {
        if (!isfinite(out[i]))
            return 0;
    }
    zdsp_graph_init(&g);
    if (zdsp_graph_add_gain(&g, -1, 1.0, &a) != 1)
        return 0;
    if (zdsp_graph_add_gain(&g, a, 1.0, &s) != 1)
        return 0;
    if (zdsp_graph_connect(&g, a, 0, s) != 1)
        return 0;
    if (zdsp_graph_prepare(&g) != 0)
        return 0;
    return 1;
}

static void put_u32(unsigned char *p, uint32_t v)
{
    p[0] = (unsigned char)v;
    p[1] = (unsigned char)(v >> 8);
    p[2] = (unsigned char)(v >> 16);
    p[3] = (unsigned char)(v >> 24);
}

int main(void)
{
    unsigned char raw[16];
    int milli = 0;
    uint64_t digest;
    if (!spectrum_ok())
        return fail("spectrum");
    if (!biquad_ok(&milli))
        return fail("biquad");
    if (!graph_ok())
        return fail("graph");
    put_u32(raw + 0, 9);
    put_u32(raw + 4, 38);
    put_u32(raw + 8, 1);
    put_u32(raw + 12, (uint32_t)milli);
    digest = zdsp_fnv1a64(raw, sizeof raw);
    printf("zdsp fnv1a64 %016llx\n", (unsigned long long)digest);
    return 0;
}
