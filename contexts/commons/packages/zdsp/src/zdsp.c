/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zdsp/zdsp.h"

#include <limits.h>
#include <math.h>
#include <string.h>

static const double ZDSP_PI = 3.14159265358979323846;

static int zdsp_pow2(int n)
{
    if (n < 2)
        return 0;
    return (n & (n - 1)) == 0;
}

static int zdsp_cpx_finite(const struct zdsp_cpx *x, int n)
{
    int i;
    for (i = 0; i < n; i++) {
        if (!isfinite(x[i].re) || !isfinite(x[i].im))
            return 0;
    }
    return 1;
}

static int zdsp_real_finite(const double *x, int n)
{
    int i;
    for (i = 0; i < n; i++) {
        if (!isfinite(x[i]))
            return 0;
    }
    return 1;
}

static void zdsp_zero(double *out, int n)
{
    int i;
    for (i = 0; i < n; i++)
        out[i] = 0.0;
}

static int zdsp_bits(int n)
{
    int b = 0;
    while (n > 1) {
        n >>= 1;
        b++;
    }
    return b;
}

static int zdsp_revbits(int x, int bits)
{
    int rev = 0;
    int b;
    for (b = 0; b < bits; b++) {
        rev = (rev << 1) | (x & 1);
        x >>= 1;
    }
    return rev;
}

static void zdsp_reverse(struct zdsp_cpx *a, int n)
{
    int bits = zdsp_bits(n);
    int i;
    for (i = 0; i < n; i++) {
        int rev = zdsp_revbits(i, bits);
        if (i < rev) {
            struct zdsp_cpx s = a[i];
            a[i] = a[rev];
            a[rev] = s;
        }
    }
}

static void zdsp_stage(struct zdsp_cpx *a, int n, int len, int sign)
{
    double ang = (double)sign * 2.0 * ZDSP_PI / (double)len;
    int half = len >> 1;
    int i;
    for (i = 0; i < n; i += len) {
        int k;
        for (k = 0; k < half; k++) {
            double wr = cos(ang * (double)k);
            double wi = sin(ang * (double)k);
            int j = i + k;
            int m = j + half;
            double tr = wr * a[m].re - wi * a[m].im;
            double ti = wr * a[m].im + wi * a[m].re;
            double ur = a[j].re;
            double ui = a[j].im;
            a[j].re = ur + tr;
            a[j].im = ui + ti;
            a[m].re = ur - tr;
            a[m].im = ui - ti;
        }
    }
}

static void zdsp_transform(struct zdsp_cpx *a, int n, int sign)
{
    int len = 2;
    zdsp_reverse(a, n);
    while (len <= n) {
        zdsp_stage(a, n, len, sign);
        if (len > n / 2)
            break;
        len *= 2;
    }
}

static void zdsp_scale(struct zdsp_cpx *x, int n)
{
    double inv = 1.0 / (double)n;
    int i;
    for (i = 0; i < n; i++) {
        x[i].re *= inv;
        x[i].im *= inv;
    }
}

static int zdsp_xform_ok(struct zdsp_cpx *x, int n)
{
    if (!x || !zdsp_pow2(n))
        return 0;
    return zdsp_cpx_finite(x, n);
}

int zdsp_fft(struct zdsp_cpx *x, int n)
{
    if (!zdsp_xform_ok(x, n))
        return 0;
    zdsp_transform(x, n, -1);
    return 1;
}

int zdsp_ifft(struct zdsp_cpx *x, int n)
{
    if (!zdsp_xform_ok(x, n))
        return 0;
    zdsp_transform(x, n, 1);
    zdsp_scale(x, n);
    return 1;
}

static double zdsp_wnd_at(int kind, int i, int n)
{
    double t = 2.0 * ZDSP_PI * (double)i / (double)n;
    double c1 = cos(t);
    double c2 = cos(2.0 * t);
    if (kind == ZDSP_WINDOW_RECT)
        return 1.0;
    if (kind == ZDSP_WINDOW_HANN)
        return 0.5 - 0.5 * c1;
    if (kind == ZDSP_WINDOW_HAMMING)
        return 0.54 - 0.46 * c1;
    if (kind == ZDSP_WINDOW_BLACKMAN)
        return 0.42 - 0.5 * c1 + 0.08 * c2;
    return 0.0;
}

int zdsp_window(int kind, double *w, int n, double *coherent_gain)
{
    double sum = 0.0;
    int i;
    if (!w || !coherent_gain || n < 1)
        return 0;
    if (kind < ZDSP_WINDOW_RECT || kind > ZDSP_WINDOW_BLACKMAN)
        return 0;
    for (i = 0; i < n; i++) {
        w[i] = zdsp_wnd_at(kind, i, n);
        sum += w[i];
    }
    *coherent_gain = sum / (double)n;
    return 1;
}

static int zdsp_kind_ok(int kind)
{
    return kind >= ZDSP_BQ_LPF && kind <= ZDSP_BQ_PEAK;
}

static int zdsp_pos_ok(double x)
{
    return isfinite(x) && x > 0.0;
}

static int zdsp_band_ok(double freq, double sr)
{
    if (!zdsp_pos_ok(sr) || !zdsp_pos_ok(freq))
        return 0;
    if (!(freq < sr * 0.5))
        return 0;
    return 1;
}

static int zdsp_design_args(int kind, double freq, double q, double gain, double sr)
{
    if (!zdsp_kind_ok(kind) || !zdsp_band_ok(freq, sr))
        return 0;
    if (!zdsp_pos_ok(q) || !isfinite(gain))
        return 0;
    return 1;
}

static void zdsp_bq_clear(struct zdsp_biquad *bq)
{
    bq->b0 = 0.0;
    bq->b1 = 0.0;
    bq->b2 = 0.0;
    bq->a1 = 0.0;
    bq->a2 = 0.0;
    bq->z1 = 0.0;
    bq->z2 = 0.0;
}

static int zdsp_store(struct zdsp_biquad *bq, double b0, double b1, double b2,
                      double a0, double a1, double a2)
{
    if (!isfinite(a0) || a0 == 0.0)
        return 0;
    bq->b0 = b0 / a0;
    bq->b1 = b1 / a0;
    bq->b2 = b2 / a0;
    bq->a1 = a1 / a0;
    bq->a2 = a2 / a0;
    bq->z1 = 0.0;
    bq->z2 = 0.0;
    if (!isfinite(bq->b0) || !isfinite(bq->b1) || !isfinite(bq->b2))
        return 0;
    if (!isfinite(bq->a1) || !isfinite(bq->a2))
        return 0;
    return 1;
}

static int zdsp_shape_lpf(struct zdsp_biquad *bq, double cw, double alpha)
{
    double b0 = (1.0 - cw) * 0.5;
    return zdsp_store(bq, b0, 1.0 - cw, b0, 1.0 + alpha, -2.0 * cw, 1.0 - alpha);
}

static int zdsp_shape_hpf(struct zdsp_biquad *bq, double cw, double alpha)
{
    double b0 = (1.0 + cw) * 0.5;
    return zdsp_store(bq, b0, -(1.0 + cw), b0, 1.0 + alpha, -2.0 * cw, 1.0 - alpha);
}

static int zdsp_shape_bpf(struct zdsp_biquad *bq, double cw, double alpha)
{
    return zdsp_store(bq, alpha, 0.0, -alpha, 1.0 + alpha, -2.0 * cw, 1.0 - alpha);
}

static int zdsp_shape_notch(struct zdsp_biquad *bq, double cw, double alpha)
{
    return zdsp_store(bq, 1.0, -2.0 * cw, 1.0, 1.0 + alpha, -2.0 * cw, 1.0 - alpha);
}

static int zdsp_peak_terms(double alpha, double A, double *b0, double *b2,
                          double *a0, double *a2)
{
    if (!(A > 0.0) || !isfinite(A))
        return 0;
    *b0 = 1.0 + alpha * A;
    *b2 = 1.0 - alpha * A;
    *a0 = 1.0 + alpha / A;
    *a2 = 1.0 - alpha / A;
    if (!(A > 0.0) || !isfinite(A) || !(fabs(*a0) > 0.0) || !isfinite(*a0))
        return 0;
    if (!isfinite(*b0) || !isfinite(*b2) || !isfinite(*a2))
        return 0;
    return 1;
}

static int zdsp_shape_peak(struct zdsp_biquad *bq, double cw, double alpha, double A)
{
    double b0;
    double b2;
    double a0;
    double a2;
    if (!zdsp_peak_terms(alpha, A, &b0, &b2, &a0, &a2))
        return 0;
    return zdsp_store(bq, b0, -2.0 * cw, b2, a0, -2.0 * cw, a2);
}

static int zdsp_shape(struct zdsp_biquad *bq, int kind, double cw, double alpha, double A)
{
    if (kind == ZDSP_BQ_LPF)
        return zdsp_shape_lpf(bq, cw, alpha);
    if (kind == ZDSP_BQ_HPF)
        return zdsp_shape_hpf(bq, cw, alpha);
    if (kind == ZDSP_BQ_BPF)
        return zdsp_shape_bpf(bq, cw, alpha);
    if (kind == ZDSP_BQ_NOTCH)
        return zdsp_shape_notch(bq, cw, alpha);
    if (kind == ZDSP_BQ_PEAK)
        return zdsp_shape_peak(bq, cw, alpha, A);
    return 0;
}

int zdsp_biquad_design(struct zdsp_biquad *bq, int kind, double freq_hz, double q,
                       double gain_db, double sample_rate_hz)
{
    double w;
    double alpha;
    double A = 1.0;
    if (!bq)
        return 0;
    if (!zdsp_design_args(kind, freq_hz, q, gain_db, sample_rate_hz)) {
        zdsp_bq_clear(bq);
        return 0;
    }
    w = 2.0 * ZDSP_PI * freq_hz / sample_rate_hz;
    alpha = sin(w) / (2.0 * q);
    if (kind == ZDSP_BQ_PEAK)
        A = pow(10.0, gain_db / 40.0);
    if (!zdsp_shape(bq, kind, cos(w), alpha, A)) {
        zdsp_bq_clear(bq);
        return 0;
    }
    return 1;
}

static int zdsp_bq_finite(const struct zdsp_biquad *b)
{
    if (!isfinite(b->b0) || !isfinite(b->b1) || !isfinite(b->b2))
        return 0;
    if (!isfinite(b->a1) || !isfinite(b->a2))
        return 0;
    if (!isfinite(b->z1) || !isfinite(b->z2))
        return 0;
    return 1;
}

static double zdsp_bq_tick(struct zdsp_biquad *bq, double x)
{
    double y = bq->b0 * x + bq->z1;
    bq->z1 = bq->b1 * x - bq->a1 * y + bq->z2;
    bq->z2 = bq->b2 * x - bq->a2 * y;
    return y;
}

int zdsp_biquad_process(struct zdsp_biquad *bq, const double *in, double *out, int n)
{
    int i;
    if (!bq || !in || !out || n < 0)
        return 0;
    if (!zdsp_bq_finite(bq)) {
        if (n > 0)
            zdsp_zero(out, n);
        return 0;
    }
    if (n == 0)
        return 1;
    if (!zdsp_real_finite(in, n)) {
        zdsp_zero(out, n);
        return 0;
    }
    for (i = 0; i < n; i++)
        out[i] = zdsp_bq_tick(bq, in[i]);
    return 1;
}

static void zdsp_zpow(double w, double *z1r, double *z1i, double *z2r, double *z2i)
{
    double c = cos(w);
    double s = sin(w);
    *z1r = c;
    *z1i = -s;
    *z2r = c * c - s * s;
    *z2i = -2.0 * s * c;
}

static double zdsp_div_mag2(double nr, double ni, double dr, double di)
{
    double d2 = dr * dr + di * di;
    if (!(d2 > 0.0) || !isfinite(d2))
        return -1.0;
    return (nr * nr + ni * ni) / d2;
}

int zdsp_biquad_mag_db(const struct zdsp_biquad *bq, double freq_hz,
                       double sample_rate_hz, double *out_db)
{
    double w, z1r, z1i, z2r, z2i, nr, ni, dr, di, m2;
    if (!bq || !out_db)
        return 0;
    if (!zdsp_band_ok(freq_hz, sample_rate_hz) || !zdsp_bq_finite(bq))
        return 0;
    w = 2.0 * ZDSP_PI * freq_hz / sample_rate_hz;
    zdsp_zpow(w, &z1r, &z1i, &z2r, &z2i);
    nr = bq->b0 + bq->b1 * z1r + bq->b2 * z2r;
    ni = bq->b1 * z1i + bq->b2 * z2i;
    dr = 1.0 + bq->a1 * z1r + bq->a2 * z2r;
    di = bq->a1 * z1i + bq->a2 * z2i;
    m2 = zdsp_div_mag2(nr, ni, dr, di);
    if (!isfinite(m2) || m2 < 0.0)
        return 0;
    if (m2 == 0.0) {
        *out_db = -240.0;
        return 1;
    }
    *out_db = 10.0 * log10(m2);
    if (!isfinite(*out_db))
        return 0;
    return 1;
}

static void zdsp_fir_shift(double *state, int nstate, double x)
{
    int k;
    if (nstate < 1)
        return;
    for (k = nstate - 1; k > 0; k--)
        state[k] = state[k - 1];
    state[0] = x;
}

static double zdsp_fir_dot(const double *coef, int ncoef, double x, const double *state)
{
    double y = coef[0] * x;
    int k;
    for (k = 1; k < ncoef; k++)
        y += coef[k] * state[k - 1];
    return y;
}

static int zdsp_fir_args(const double *coef, const double *in, double *out,
                         int ncoef, int n, const double *state)
{
    if (!coef || !in || !out || ncoef < 1 || n < 0)
        return 0;
    if (ncoef > 1 && !state)
        return 0;
    return 1;
}

static int zdsp_fir_clean(const double *coef, int ncoef, const double *in, int n,
                          const double *state)
{
    if (!zdsp_real_finite(coef, ncoef) || !zdsp_real_finite(in, n))
        return 0;
    if (ncoef > 1 && !zdsp_real_finite(state, ncoef - 1))
        return 0;
    return 1;
}

int zdsp_fir_process(const double *coef, int ncoef, const double *in, double *out,
                     int n, double *state)
{
    int i;
    if (!out || n < 0)
        return 0;
    if (!zdsp_fir_args(coef, in, out, ncoef, n, state)) {
        if (n > 0)
            zdsp_zero(out, n);
        return 0;
    }
    if (n == 0)
        return 1;
    if (!zdsp_fir_clean(coef, ncoef, in, n, state)) {
        zdsp_zero(out, n);
        return 0;
    }
    for (i = 0; i < n; i++) {
        out[i] = zdsp_fir_dot(coef, ncoef, in[i], state);
        zdsp_fir_shift(state, ncoef - 1, in[i]);
    }
    return 1;
}

static int zdsp_len2(int na, int nb)
{
    if (na < 1 || nb < 1)
        return 0;
    if (na > INT_MAX - nb)
        return 0;
    return 1;
}

static double zdsp_acc(const double *a, int na, const double *b, int nb,
                       int k, int reverse)
{
    int i0 = k - nb + 1;
    int i1 = k < na ? k : na - 1;
    int i;
    double s = 0.0;
    if (i0 < 0)
        i0 = 0;
    for (i = i0; i <= i1; i++) {
        int jb = k - i;
        if (reverse)
            jb = nb - 1 - jb;
        s += a[i] * b[jb];
    }
    return s;
}

static int zdsp_conv_into(const double *a, int na, const double *b, int nb,
                          double *out, int reverse)
{
    int nout;
    int k;
    if (!a || !b || !out || !zdsp_len2(na, nb))
        return 0;
    nout = na + nb - 1;
    if (!zdsp_real_finite(a, na) || !zdsp_real_finite(b, nb)) {
        zdsp_zero(out, nout);
        return 0;
    }
    for (k = 0; k < nout; k++)
        out[k] = zdsp_acc(a, na, b, nb, k, reverse);
    return 1;
}

int zdsp_convolve(const double *a, int na, const double *b, int nb, double *out)
{
    return zdsp_conv_into(a, na, b, nb, out, 0);
}

int zdsp_correlate(const double *a, int na, const double *b, int nb, double *out)
{
    return zdsp_conv_into(a, na, b, nb, out, 1);
}

int zdsp_spectral_peak(const struct zdsp_cpx *spec, int n, double sample_rate_hz,
                       double *freq_hz, double *mag)
{
    int best = 0;
    double best_m = -1.0;
    int k;
    if (!spec || !freq_hz || !mag || !zdsp_pow2(n))
        return 0;
    if (!zdsp_pos_ok(sample_rate_hz) || !zdsp_cpx_finite(spec, n))
        return 0;
    for (k = 0; k <= n / 2; k++) {
        double m = hypot(spec[k].re, spec[k].im);
        if (m > best_m) {
            best_m = m;
            best = k;
        }
    }
    *freq_hz = (double)best * sample_rate_hz / (double)n;
    *mag = best_m;
    return 1;
}

uint64_t zdsp_fnv1a64(const void *data, size_t n)
{
    const unsigned char *p = (const unsigned char *)data;
    uint64_t h = 0xcbf29ce484222325ULL;
    size_t i;
    if (!p)
        return n == 0 ? h : 0;
    for (i = 0; i < n; i++) {
        h ^= (uint64_t)p[i];
        h *= 0x100000001b3ULL;
    }
    return h;
}

static int zdsp_fail_id(int *id)
{
    if (id)
        *id = -1;
    return 0;
}

static int zdsp_io_index(int src, int count)
{
    if (src < -1 || src >= count)
        return 0;
    return 1;
}

void zdsp_graph_init(struct zdsp_graph *g)
{
    if (!g)
        return;
    memset(g, 0, sizeof *g);
    g->sink = -1;
}

static int zdsp_push(struct zdsp_graph *g, struct zdsp_node node, int *id)
{
    int idx;
    if (!g || g->count >= ZDSP_GRAPH_CAP || !isfinite(node.gain))
        return zdsp_fail_id(id);
    idx = g->count;
    g->nodes[idx] = node;
    g->count = idx + 1;
    g->ready = 0;
    if (id)
        *id = idx;
    return 1;
}

int zdsp_graph_add_gain(struct zdsp_graph *g, int input, double gain, int *id)
{
    struct zdsp_node node;
    if (!g || !zdsp_io_index(input, g->count) || !isfinite(gain))
        return zdsp_fail_id(id);
    memset(&node, 0, sizeof node);
    node.kind = ZDSP_GAIN;
    node.in0 = input;
    node.in1 = -1;
    node.gain = gain;
    return zdsp_push(g, node, id);
}

int zdsp_graph_add_biquad(struct zdsp_graph *g, int input,
                          const struct zdsp_biquad *bq, int *id)
{
    struct zdsp_node node;
    if (!g || !bq || !zdsp_io_index(input, g->count) || !zdsp_bq_finite(bq))
        return zdsp_fail_id(id);
    memset(&node, 0, sizeof node);
    node.kind = ZDSP_BIQUAD;
    node.in0 = input;
    node.in1 = -1;
    node.bq = *bq;
    return zdsp_push(g, node, id);
}

int zdsp_graph_add_sum(struct zdsp_graph *g, int a, int b, int *id)
{
    struct zdsp_node node;
    if (!g || !zdsp_io_index(a, g->count) || !zdsp_io_index(b, g->count))
        return zdsp_fail_id(id);
    memset(&node, 0, sizeof node);
    node.kind = ZDSP_SUM;
    node.in0 = a;
    node.in1 = b;
    return zdsp_push(g, node, id);
}

int zdsp_graph_add_delay(struct zdsp_graph *g, int input, double *line,
                         int delay_samples, double feedback, int *id)
{
    struct zdsp_node node;
    if (!g || !line || delay_samples < 1 || !isfinite(feedback))
        return zdsp_fail_id(id);
    if (!zdsp_io_index(input, g->count))
        return zdsp_fail_id(id);
    memset(&node, 0, sizeof node);
    node.kind = ZDSP_DELAY_FEEDBACK;
    node.in0 = input;
    node.in1 = -1;
    node.gain = feedback;
    node.delay = line;
    node.delay_n = delay_samples;
    return zdsp_push(g, node, id);
}

int zdsp_graph_connect(struct zdsp_graph *g, int node, int port, int src)
{
    if (!g || node < 0 || node >= g->count)
        return 0;
    if ((port != 0 && port != 1) || !zdsp_io_index(src, g->count))
        return 0;
    if (port == 1 && g->nodes[node].kind != ZDSP_SUM)
        return 0;
    if (port == 0)
        g->nodes[node].in0 = src;
    else
        g->nodes[node].in1 = src;
    g->ready = 0;
    return 1;
}

static int zdsp_delay_sane(const struct zdsp_node *n)
{
    if (n->delay_n < 1 || !n->delay)
        return 0;
    if (n->delay_pos < 0 || n->delay_pos >= n->delay_n)
        return 0;
    if (!isfinite(n->gain))
        return 0;
    return 1;
}

static int zdsp_node_sane(const struct zdsp_graph *g, int i)
{
    const struct zdsp_node *n = &g->nodes[i];
    if (n->kind < ZDSP_GAIN || n->kind > ZDSP_DELAY_FEEDBACK)
        return 0;
    if (!zdsp_io_index(n->in0, g->count) || !zdsp_io_index(n->in1, g->count))
        return 0;
    if (n->kind == ZDSP_DELAY_FEEDBACK)
        return zdsp_delay_sane(n);
    if (n->kind == ZDSP_BIQUAD && !zdsp_bq_finite(&n->bq))
        return 0;
    if (n->kind == ZDSP_GAIN && !isfinite(n->gain))
        return 0;
    return 1;
}

static int zdsp_dep_count(const struct zdsp_node *node)
{
    int d = 0;
    if (node->kind == ZDSP_DELAY_FEEDBACK)
        return 0;
    if (node->in0 >= 0)
        d++;
    if (node->in1 >= 0)
        d++;
    return d;
}

static int zdsp_links(const struct zdsp_node *node, int src)
{
    int n = 0;
    if (node->kind == ZDSP_DELAY_FEEDBACK)
        return 0;
    if (node->in0 == src)
        n++;
    if (node->in1 == src)
        n++;
    return n;
}

static int zdsp_kahn(struct zdsp_graph *g)
{
    int deg[ZDSP_GRAPH_CAP];
    int q[ZDSP_GRAPH_CAP];
    int qh = 0;
    int qt = 0;
    int seen = 0;
    int i;
    for (i = 0; i < g->count; i++) {
        deg[i] = zdsp_dep_count(&g->nodes[i]);
        if (deg[i] == 0)
            q[qt++] = i;
    }
    while (qh < qt) {
        int u = q[qh++];
        int v;
        g->order[seen++] = u;
        for (v = 0; v < g->count; v++) {
            int loss = zdsp_links(&g->nodes[v], u);
            deg[v] -= loss;
            if (loss > 0 && deg[v] == 0)
                q[qt++] = v;
        }
    }
    return seen == g->count;
}

int zdsp_graph_prepare(struct zdsp_graph *g)
{
    int i;
    if (!g || g->count < 1) {
        if (g)
            g->ready = 0;
        return 0;
    }
    for (i = 0; i < g->count; i++) {
        if (!zdsp_node_sane(g, i)) {
            g->ready = 0;
            return 0;
        }
    }
    if (!zdsp_kahn(g)) {
        g->ready = 0;
        return 0;
    }
    g->sink = g->count - 1;
    g->ready = 1;
    return 1;
}

static double zdsp_take(int src, const double *v, double ext)
{
    if (src < 0)
        return ext;
    return v[src];
}

static int zdsp_eval(struct zdsp_node *n, const double *v, double ext, double *y)
{
    if (n->kind == ZDSP_GAIN)
        *y = n->gain * zdsp_take(n->in0, v, ext);
    else if (n->kind == ZDSP_SUM)
        *y = zdsp_take(n->in0, v, ext) + zdsp_take(n->in1, v, ext);
    else if (n->kind == ZDSP_BIQUAD)
        *y = zdsp_bq_tick(&n->bq, zdsp_take(n->in0, v, ext));
    else if (n->kind == ZDSP_DELAY_FEEDBACK)
        *y = n->delay[n->delay_pos];
    else
        *y = 0.0;
    return isfinite(*y);
}

static int zdsp_commit_delay(struct zdsp_node *n, const double *v, double ext)
{
    int next;
    double y;
    double x;
    double stored;
    if (n->kind != ZDSP_DELAY_FEEDBACK)
        return 1;
    y = n->delay[n->delay_pos];
    x = zdsp_take(n->in0, v, ext);
    stored = x + n->gain * y;
    if (!isfinite(y) || !isfinite(x) || !isfinite(stored))
        return 0;
    n->delay[n->delay_pos] = stored;
    next = n->delay_pos + 1;
    if (next >= n->delay_n)
        next = 0;
    n->delay_pos = next;
    return 1;
}

static int zdsp_lines_finite(const struct zdsp_graph *g)
{
    int i;
    for (i = 0; i < g->count; i++) {
        const struct zdsp_node *n = &g->nodes[i];
        if (n->kind == ZDSP_DELAY_FEEDBACK && !zdsp_real_finite(n->delay, n->delay_n))
            return 0;
    }
    return 1;
}

static int zdsp_sample(struct zdsp_graph *g, double x, double *y)
{
    double v[ZDSP_GRAPH_CAP];
    int t;
    memset(v, 0, sizeof v);
    for (t = 0; t < g->count; t++) {
        int id = g->order[t];
        if (!zdsp_eval(&g->nodes[id], v, x, &v[id]))
            return 0;
    }
    for (t = 0; t < g->count; t++) {
        if (!zdsp_commit_delay(&g->nodes[t], v, x))
            return 0;
    }
    *y = v[g->sink];
    return isfinite(*y);
}

static int zdsp_graph_fail(double *out, int n)
{
    if (n > 0)
        zdsp_zero(out, n);
    return 0;
}

int zdsp_graph_process(struct zdsp_graph *g, const double *in, double *out, int n)
{
    int i;
    if (!out || n < 0)
        return 0;
    if (!g || !in || !g->ready || !zdsp_lines_finite(g))
        return zdsp_graph_fail(out, n);
    if (n > 0 && !zdsp_real_finite(in, n))
        return zdsp_graph_fail(out, n);
    for (i = 0; i < n; i++) {
        if (!zdsp_sample(g, in[i], &out[i]))
            return zdsp_graph_fail(out, n);
    }
    if (n > 0 && !zdsp_real_finite(out, n))
        return zdsp_graph_fail(out, n);
    return 1;
}
