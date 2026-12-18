/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zdsp/zdsp.h"

#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const double PI = 3.14159265358979323846;
static const double FS = 48000.0;
enum { N = 1024 };

static void expect_true(int cond, const char *msg)
{
    if (cond)
        return;
    fprintf(stderr, "FAIL %s\n", msg);
    exit(1);
}

static void expect_near(double a, double b, double eps, const char *msg)
{
    double d = a - b;
    if (d < 0.0)
        d = -d;
    if (d <= eps)
        return;
    fprintf(stderr, "FAIL %s (%g vs %g)\n", msg, a, b);
    exit(1);
}

static double tone(double hz, int i)
{
    return sin(2.0 * PI * hz * (double)i / FS);
}

static double mag2(struct zdsp_cpx z)
{
    return z.re * z.re + z.im * z.im;
}

static int nearest_bin(double hz)
{
    return (int)(hz * (double)N / FS + 0.5);
}

static void test_fnv(void)
{
    uint64_t empty = zdsp_fnv1a64("", 0);
    uint64_t a = zdsp_fnv1a64("a", 1);
    uint64_t foobar = zdsp_fnv1a64("foobar", 6);
    expect_true(empty == 0xcbf29ce484222325ULL, "fnv empty");
    expect_true(a == 0xaf63dc4c8601ec8cULL, "fnv a");
    expect_true(foobar == 0x85944171f73967e8ULL, "fnv foobar");
    expect_true(zdsp_fnv1a64(NULL, 0) == empty, "fnv null empty");
    expect_true(zdsp_fnv1a64(NULL, 4) == 0, "fnv null reject");
}

static void test_fft_reject(void)
{
    struct zdsp_cpx x[4];
    struct zdsp_cpx y[4];
    int i;
    for (i = 0; i < 4; i++) {
        x[i].re = (double)i + 1.0;
        x[i].im = 0.0;
    }
    y[0] = x[0];
    y[1] = x[1];
    y[2] = x[2];
    y[3] = x[3];
    expect_true(zdsp_fft(NULL, 4) == 0, "fft null");
    expect_true(zdsp_fft(x, 1) == 0, "fft n=1");
    expect_true(zdsp_fft(x, 3) == 0, "fft n=3");
    expect_true(zdsp_fft(x, 0) == 0, "fft n=0");
    expect_true(zdsp_fft(x, -2) == 0, "fft negative");
    expect_near(x[0].re, y[0].re, 0.0, "untouched 0");
    expect_near(x[2].re, y[2].re, 0.0, "untouched 2");
    x[1].re = nan("");
    expect_true(zdsp_fft(x, 4) == 0, "fft nan");
    expect_near(x[0].re, 1.0, 0.0, "nan leaves others");
    x[1].re = 2.0;
    x[3].im = 1.0e300 * 1.0e300;
    expect_true(zdsp_ifft(x, 4) == 0, "ifft inf");
    expect_near(x[0].re, 1.0, 0.0, "inf leaves sample");
}

static void test_fft_n2(void)
{
    struct zdsp_cpx x[2];
    x[0].re = 1.0;
    x[0].im = 0.0;
    x[1].re = 2.0;
    x[1].im = 0.0;
    expect_true(zdsp_fft(x, 2) == 1, "fft2");
    expect_near(x[0].re, 3.0, 1e-15, "X0");
    expect_near(x[0].im, 0.0, 1e-15, "X0i");
    expect_near(x[1].re, -1.0, 1e-15, "X1");
    expect_near(x[1].im, 0.0, 1e-15, "X1i");
    expect_true(zdsp_ifft(x, 2) == 1, "ifft2");
    expect_near(x[0].re, 1.0, 1e-15, "round 0");
    expect_near(x[1].re, 2.0, 1e-15, "round 1");
}

static void fill_pair(struct zdsp_cpx *x)
{
    int i;
    for (i = 0; i < N; i++) {
        x[i].re = tone(440.0, i) + tone(1760.0, i);
        x[i].im = 0.0;
    }
}

static void test_roundtrip(void)
{
    struct zdsp_cpx x[N];
    struct zdsp_cpx y[N];
    double worst = 0.0;
    int i;
    fill_pair(x);
    memcpy(y, x, sizeof x);
    expect_true(zdsp_fft(x, N) == 1, "fft tone");
    expect_true(zdsp_ifft(x, N) == 1, "ifft tone");
    for (i = 0; i < N; i++) {
        double dr = x[i].re - y[i].re;
        double di = x[i].im - y[i].im;
        if (dr < 0.0)
            dr = -dr;
        if (di < 0.0)
            di = -di;
        if (dr > worst)
            worst = dr;
        if (di > worst)
            worst = di;
    }
    expect_true(worst < 1e-12, "round trip 1e-12");
}

static void test_parseval_and_peaks(void)
{
    struct zdsp_cpx x[N];
    double time_e = 0.0;
    double freq_e = 0.0;
    double rel;
    int bin_a = nearest_bin(440.0);
    int bin_b = nearest_bin(1760.0);
    int i;
    fill_pair(x);
    for (i = 0; i < N; i++)
        time_e += mag2(x[i]);
    expect_true(zdsp_fft(x, N) == 1, "fft parseval");
    for (i = 0; i < N; i++)
        freq_e += mag2(x[i]);
    rel = (freq_e / (double)N - time_e) / time_e;
    if (rel < 0.0)
        rel = -rel;
    expect_true(rel < 1e-10, "parseval");
    expect_true(bin_a == 9, "440 bin");
    expect_true(bin_b == 38, "1760 bin");
    expect_true(mag2(x[bin_a]) > mag2(x[bin_a - 1]), "440 above left");
    expect_true(mag2(x[bin_a]) > mag2(x[bin_a + 1]), "440 above right");
    expect_true(mag2(x[bin_b]) > mag2(x[bin_b - 1]), "1760 above left");
    expect_true(mag2(x[bin_b]) > mag2(x[bin_b + 1]), "1760 above right");
    expect_true(mag2(x[bin_a]) > mag2(x[20]), "440 above floor");
    expect_true(mag2(x[bin_b]) > mag2(x[20]), "1760 above floor");
}

static void test_spectral_peak(void)
{
    struct zdsp_cpx x[N];
    double hz = 0.0;
    double mag = 0.0;
    int i;
    int bin;
    for (i = 0; i < N; i++) {
        x[i].re = tone(440.0, i);
        x[i].im = 0.0;
    }
    expect_true(zdsp_fft(x, N) == 1, "fft peak");
    expect_true(zdsp_spectral_peak(x, N, FS, &hz, &mag) == 1, "peak");
    bin = nearest_bin(440.0);
    expect_near(hz, (double)bin * FS / (double)N, 1e-9, "peak hz");
    expect_true(mag > 1.0, "peak mag");
    expect_true(zdsp_spectral_peak(x, 3, FS, &hz, &mag) == 0, "peak size");
    expect_true(zdsp_spectral_peak(x, N, -1.0, &hz, &mag) == 0, "peak rate");
}

static void test_windows(void)
{
    double w[N];
    double gain = -1.0;
    expect_true(zdsp_window(ZDSP_WINDOW_RECT, w, N, &gain) == 1, "rect");
    expect_near(gain, 1.0, 1e-15, "rect gain");
    expect_near(w[0], 1.0, 0.0, "rect sample");
    expect_true(zdsp_window(ZDSP_WINDOW_HANN, w, N, &gain) == 1, "hann");
    expect_near(gain, 0.5, 1e-12, "hann gain");
    expect_near(w[0], 0.0, 1e-12, "hann edge");
    expect_near(w[N / 2], 1.0, 1e-12, "hann mid");
    expect_true(zdsp_window(ZDSP_WINDOW_HAMMING, w, N, &gain) == 1, "hamming");
    expect_near(gain, 0.54, 1e-12, "hamming gain");
    expect_near(w[0], 0.08, 1e-12, "hamming edge");
    expect_true(zdsp_window(ZDSP_WINDOW_BLACKMAN, w, N, &gain) == 1, "blackman");
    expect_near(gain, 0.42, 1e-12, "blackman gain");
    expect_near(w[0], 0.0, 1e-12, "blackman edge");
    expect_true(zdsp_window(0, w, N, &gain) == 0, "window kind");
    expect_true(zdsp_window(ZDSP_WINDOW_RECT, w, 0, &gain) == 0, "window n");
    expect_true(zdsp_window(ZDSP_WINDOW_RECT, NULL, N, &gain) == 0, "window null");
}

static void test_biquad_response(void)
{
    struct zdsp_biquad bq;
    double db = 0.0;
    double ny = 0.0;
    expect_true(zdsp_biquad_design(&bq, ZDSP_BQ_LPF, 1000.0, 0.7071, 0.0, FS) == 1,
                "lpf design");
    expect_true(zdsp_biquad_mag_db(&bq, 1000.0, FS, &db) == 1, "lpf fc");
    expect_near(db, -3.0103, 0.05, "lpf -3 dB");
    expect_true(zdsp_biquad_mag_db(&bq, 100.0, FS, &db) == 1, "lpf pass");
    expect_near(db, 0.0, 0.05, "lpf 100 Hz");
    expect_true(zdsp_biquad_mag_db(&bq, 10000.0, FS, &db) == 1, "lpf stop");
    expect_true(db < -35.0, "lpf 10 kHz");
    expect_true(zdsp_biquad_design(&bq, ZDSP_BQ_LPF, 1000.0, 0.0, 0.0, FS) == 0, "q");
    expect_near(bq.b0, 0.0, 0.0, "q clears");
    expect_near(bq.a1, 0.0, 0.0, "q clears a1");
    expect_true(zdsp_biquad_design(&bq, ZDSP_BQ_LPF, FS * 0.5, 0.7071, 0.0, FS) == 0,
                "nyquist");
    expect_true(zdsp_biquad_design(&bq, ZDSP_BQ_LPF, nan(""), 0.7071, 0.0, FS) == 0,
                "nan freq");
    expect_true(zdsp_biquad_design(&bq, ZDSP_BQ_HPF, 1000.0, 0.7071, nan(""), FS) == 0,
                "nan gain");
    expect_true(zdsp_biquad_design(&bq, 0, 1000.0, 0.7071, 0.0, FS) == 0, "kind");
    expect_true(zdsp_biquad_design(&bq, ZDSP_BQ_HPF, 1000.0, 0.7071, 0.0, FS) == 1, "hpf");
    expect_true(zdsp_biquad_mag_db(&bq, 10000.0, FS, &db) == 1, "hpf hi");
    expect_near(db, 0.0, 0.2, "hpf 10 kHz");
    expect_true(zdsp_biquad_mag_db(&bq, 100.0, FS, &db) == 1, "hpf lo");
    expect_true(db < -35.0, "hpf 100 Hz");
    expect_true(zdsp_biquad_design(&bq, ZDSP_BQ_BPF, 1000.0, 2.0, 0.0, FS) == 1, "bpf");
    expect_true(zdsp_biquad_mag_db(&bq, 1000.0, FS, &db) == 1, "bpf fc");
    expect_near(db, 0.0, 0.05, "bpf 0 dB");
    expect_true(zdsp_biquad_design(&bq, ZDSP_BQ_NOTCH, 1000.0, 2.0, 0.0, FS) == 1, "notch");
    expect_true(zdsp_biquad_mag_db(&bq, 1000.0, FS, &db) == 1, "notch fc");
    expect_true(db < -40.0, "notch depth");
    expect_true(zdsp_biquad_design(&bq, ZDSP_BQ_PEAK, 1000.0, 1.0, 6.0, FS) == 1, "peak");
    expect_true(zdsp_biquad_mag_db(&bq, 1000.0, FS, &db) == 1, "peak fc");
    expect_near(db, 6.0, 0.05, "peak +6");
    expect_true(zdsp_biquad_mag_db(&bq, 0.0, FS, &ny) == 0, "dc probe");
    (void)ny;
}

static void test_biquad_block(void)
{
    struct zdsp_biquad bq;
    double in[32];
    double out[32];
    double z1;
    int i;
    expect_true(zdsp_biquad_design(&bq, ZDSP_BQ_LPF, 1000.0, 0.7071, 0.0, FS) == 1,
                "block design");
    for (i = 0; i < 32; i++)
        in[i] = 1.0;
    expect_true(zdsp_biquad_process(&bq, in, out, 32) == 1, "dc block");
    expect_true(out[31] > 0.9, "dc rises");
    expect_true(isfinite(out[31]), "dc finite");
    z1 = bq.z1;
    in[3] = nan("");
    out[0] = 4.0;
    expect_true(zdsp_biquad_process(&bq, in, out, 32) == 0, "block nan");
    expect_near(out[0], 0.0, 0.0, "block zeroed");
    expect_near(bq.z1, z1, 0.0, "state held");
}

static void test_fir_conv(void)
{
    double coef[3] = {0.25, 0.5, 0.25};
    double in[4] = {1.0, 0.0, 0.0, 0.0};
    double state[2] = {0.0, 0.0};
    double out[4];
    double a[2] = {1.0, 2.0};
    double b[2] = {3.0, 4.0};
    double c[3];
    expect_true(zdsp_fir_process(coef, 3, in, out, 4, state) == 1, "fir");
    expect_near(out[0], 0.25, 1e-15, "fir0");
    expect_near(out[1], 0.5, 1e-15, "fir1");
    expect_near(out[2], 0.25, 1e-15, "fir2");
    expect_near(out[3], 0.0, 1e-15, "fir3");
    in[1] = nan("");
    out[0] = 9.0;
    expect_true(zdsp_fir_process(coef, 3, in, out, 4, state) == 0, "fir nan");
    expect_near(out[0], 0.0, 0.0, "fir zeroed");
    expect_true(zdsp_convolve(a, 2, b, 2, c) == 1, "conv");
    expect_near(c[0], 3.0, 1e-15, "conv0");
    expect_near(c[1], 10.0, 1e-15, "conv1");
    expect_near(c[2], 8.0, 1e-15, "conv2");
    expect_true(zdsp_correlate(a, 2, b, 2, c) == 1, "corr");
    expect_near(c[0], 4.0, 1e-15, "corr0");
    expect_near(c[1], 11.0, 1e-15, "corr1");
    expect_near(c[2], 6.0, 1e-15, "corr2");
    a[0] = nan("");
    c[0] = 3.0;
    expect_true(zdsp_convolve(a, 2, b, 2, c) == 0, "conv nan");
    expect_near(c[0], 0.0, 0.0, "conv zeroed");
    expect_true(zdsp_convolve(a, 0, b, 2, c) == 0, "conv empty");
}

static double rms_tail(const double *x, int n, int skip)
{
    double s = 0.0;
    int i;
    int count = 0;
    for (i = skip; i < n; i++) {
        s += x[i] * x[i];
        count++;
    }
    return sqrt(s / (double)count);
}

static void test_delay_impulse(void)
{
    struct zdsp_graph g;
    double line[4] = {0.0, 0.0, 0.0, 0.0};
    double in[8] = {1.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0};
    double out[8];
    int d = -1;
    int a = -1;
    int i;
    zdsp_graph_init(&g);
    expect_true(zdsp_graph_add_delay(&g, -1, line, 4, 0.0, &d) == 1, "add delay");
    expect_true(zdsp_graph_add_gain(&g, d, 1.0, &a) == 1, "add gain");
    expect_true(zdsp_graph_prepare(&g) == 1, "delay prepare");
    expect_true(zdsp_graph_process(&g, in, out, 8) == 1, "delay run");
    for (i = 0; i < 4; i++)
        expect_near(out[i], 0.0, 1e-15, "delay quiet");
    expect_near(out[4], 1.0, 1e-15, "delay hit");
    expect_near(out[5], 0.0, 1e-15, "delay tail");
    expect_true(zdsp_graph_add_delay(&g, -1, line, 0, 0.5, &d) == 0, "delay 0");
}

static void test_graph_chain(void)
{
    struct zdsp_graph g;
    struct zdsp_biquad bq;
    double line[16];
    double low[2048];
    double high[2048];
    double out_lo[2048];
    double out_hi[2048];
    int b = -1;
    int d = -1;
    int a = -1;
    int i;
    expect_true(zdsp_biquad_design(&bq, ZDSP_BQ_LPF, 1000.0, 0.7071, 0.0, FS) == 1,
                "chain lpf");
    memset(line, 0, sizeof line);
    zdsp_graph_init(&g);
    expect_true(zdsp_graph_add_biquad(&g, -1, &bq, &b) == 1, "node lpf");
    expect_true(zdsp_graph_add_delay(&g, b, line, 16, 0.5, &d) == 1, "node delay");
    expect_true(zdsp_graph_add_gain(&g, d, 0.5, &a) == 1, "node gain");
    expect_true(zdsp_graph_prepare(&g) == 1, "chain prepare");
    for (i = 0; i < 2048; i++) {
        low[i] = tone(100.0, i);
        high[i] = tone(10000.0, i);
    }
    expect_true(zdsp_graph_process(&g, low, out_lo, 2048) == 1, "chain low");
    for (i = 0; i < 2048; i++)
        expect_true(isfinite(out_lo[i]), "chain finite");
    memset(line, 0, sizeof line);
    zdsp_graph_init(&g);
    zdsp_biquad_design(&bq, ZDSP_BQ_LPF, 1000.0, 0.7071, 0.0, FS);
    zdsp_graph_add_biquad(&g, -1, &bq, &b);
    zdsp_graph_add_delay(&g, b, line, 1, 0.0, &d);
    zdsp_graph_add_gain(&g, d, 1.0, &a);
    expect_true(zdsp_graph_prepare(&g) == 1, "probe prepare");
    expect_true(zdsp_graph_process(&g, low, out_lo, 2048) == 1, "probe low");
    zdsp_graph_init(&g);
    memset(line, 0, sizeof line);
    zdsp_biquad_design(&bq, ZDSP_BQ_LPF, 1000.0, 0.7071, 0.0, FS);
    zdsp_graph_add_biquad(&g, -1, &bq, &b);
    zdsp_graph_add_delay(&g, b, line, 1, 0.0, &d);
    zdsp_graph_add_gain(&g, d, 1.0, &a);
    zdsp_graph_prepare(&g);
    expect_true(zdsp_graph_process(&g, high, out_hi, 2048) == 1, "probe high");
    expect_true(rms_tail(out_lo, 2048, 512) > 20.0 * rms_tail(out_hi, 2048, 512),
                "lpf attenuates");
}

static void test_graph_cycles(void)
{
    struct zdsp_graph g;
    double line[8];
    double in[256];
    double out[256];
    int a = -1;
    int b = -1;
    int s = -1;
    int d = -1;
    int i;
    memset(line, 0, sizeof line);
    zdsp_graph_init(&g);
    expect_true(zdsp_graph_add_gain(&g, -1, 1.0, &a) == 1, "cyc a");
    expect_true(zdsp_graph_add_gain(&g, a, 1.0, &b) == 1, "cyc b");
    expect_true(zdsp_graph_connect(&g, a, 0, b) == 1, "wire cycle");
    expect_true(zdsp_graph_prepare(&g) == 0, "zero-delay rejected");
    out[0] = 5.0;
    expect_true(zdsp_graph_process(&g, in, out, 8) == 0, "unready process");
    expect_near(out[0], 0.0, 0.0, "unready zeroed");

    zdsp_graph_init(&g);
    expect_true(zdsp_graph_add_sum(&g, -1, -1, &s) == 1, "sum");
    expect_true(zdsp_graph_add_gain(&g, s, 0.5, &a) == 1, "loop gain");
    expect_true(zdsp_graph_add_delay(&g, a, line, 8, 0.0, &d) == 1, "loop delay");
    expect_true(zdsp_graph_connect(&g, s, 1, d) == 1, "close loop");
    expect_true(zdsp_graph_prepare(&g) == 1, "delay cycle allowed");
    for (i = 0; i < 256; i++)
        in[i] = tone(440.0, i);
    expect_true(zdsp_graph_process(&g, in, out, 256) == 1, "loop run");
    for (i = 0; i < 256; i++)
        expect_true(isfinite(out[i]), "loop finite");

    zdsp_graph_init(&g);
    expect_true(zdsp_graph_add_sum(&g, -1, -1, &s) == 1, "self sum");
    expect_true(zdsp_graph_connect(&g, s, 1, s) == 1, "self wire");
    expect_true(zdsp_graph_prepare(&g) == 0, "self cycle rejected");
}

static void expect_biquad_cleared(const struct zdsp_biquad *bq, const char *msg)
{
    expect_near(bq->b0, 0.0, 0.0, msg);
    expect_near(bq->b1, 0.0, 0.0, msg);
    expect_near(bq->b2, 0.0, 0.0, msg);
    expect_near(bq->a1, 0.0, 0.0, msg);
    expect_near(bq->a2, 0.0, 0.0, msg);
}

static void test_review_edges(void)
{
    struct zdsp_biquad bq;
    struct zdsp_cpx spec[4];
    struct zdsp_graph g;
    double coef[1] = {1.0};
    double in[4] = {1.0, 1.0, 1.0, 1.0};
    double out[4];
    double line[4] = {0.0, 0.0, 0.0, 0.0};
    double hz = 0.0;
    double mag = -1.0;
    int d = -1;
    int i;
    memset(&bq, 0x5a, sizeof bq);
    expect_true(zdsp_biquad_design(&bq, ZDSP_BQ_PEAK, 1000.0, 1.0, 1.0e9, FS) == 0,
                "peak +inf gain");
    expect_biquad_cleared(&bq, "peak +inf cleared");
    expect_true(isfinite(bq.b0) && isfinite(bq.a1), "peak +inf finite");
    memset(&bq, 0x5a, sizeof bq);
    expect_true(zdsp_biquad_design(&bq, ZDSP_BQ_PEAK, 1000.0, 1.0, -1.0e9, FS) == 0,
                "peak zero A");
    expect_biquad_cleared(&bq, "peak zero A cleared");

    for (i = 0; i < 4; i++) {
        spec[i].re = 0.0;
        spec[i].im = 0.0;
    }
    spec[1].re = 1.0e200;
    spec[1].im = 1.0e200;
    expect_true(zdsp_spectral_peak(spec, 4, FS, &hz, &mag) == 1, "huge peak");
    expect_true(isfinite(mag) && mag > 1.0e200, "huge mag finite");
    expect_near(hz, FS / 4.0, 1e-9, "huge bin");

    out[0] = 7.0;
    out[1] = 7.0;
    out[2] = 7.0;
    out[3] = 7.0;
    expect_true(zdsp_fir_process(NULL, 1, in, out, 4, NULL) == 0, "fir null coef");
    expect_near(out[0], 0.0, 0.0, "fir invalid zero0");
    expect_near(out[3], 0.0, 0.0, "fir invalid zero3");
    out[0] = 7.0;
    expect_true(zdsp_fir_process(coef, 0, in, out, 4, NULL) == 0, "fir ncoef");
    expect_near(out[0], 0.0, 0.0, "fir ncoef zero");

    line[2] = nan("");
    zdsp_graph_init(&g);
    expect_true(zdsp_graph_add_delay(&g, -1, line, 4, 0.5, &d) == 1, "nan line");
    expect_true(zdsp_graph_prepare(&g) == 1, "nan line prepare");
    out[0] = 3.0;
    expect_true(zdsp_graph_process(&g, in, out, 4) == 0, "nan line rejected");
    expect_near(out[0], 0.0, 0.0, "nan line zeroed");
    expect_near(out[3], 0.0, 0.0, "nan line zeroed tail");

    line[0] = 0.0;
    line[1] = 0.0;
    line[2] = 0.0;
    line[3] = 0.0;
    in[1] = INFINITY;
    zdsp_graph_init(&g);
    expect_true(zdsp_graph_add_delay(&g, -1, line, 4, 0.0, &d) == 1, "inf in delay");
    expect_true(zdsp_graph_prepare(&g) == 1, "inf in prepare");
    out[0] = 3.0;
    expect_true(zdsp_graph_process(&g, in, out, 4) == 0, "inf in rejected");
    expect_near(out[0], 0.0, 0.0, "inf in zeroed");

    in[1] = 1.0;
    zdsp_graph_init(&g);
    expect_true(zdsp_graph_add_gain(&g, -1, 1.0e308, &d) == 1, "huge gain");
    expect_true(zdsp_graph_prepare(&g) == 1, "huge gain prepare");
    out[0] = 3.0;
    in[0] = 1.0e308;
    expect_true(zdsp_graph_process(&g, in, out, 1) == 0, "nonfinite out rejected");
    expect_near(out[0], 0.0, 0.0, "nonfinite out zeroed");
}

int main(void)
{
    test_fnv();
    test_fft_reject();
    test_fft_n2();
    test_roundtrip();
    test_parseval_and_peaks();
    test_spectral_peak();
    test_windows();
    test_biquad_response();
    test_biquad_block();
    test_fir_conv();
    test_delay_impulse();
    test_graph_chain();
    test_graph_cycles();
    test_review_edges();
    puts("ok");
    return 0;
}
