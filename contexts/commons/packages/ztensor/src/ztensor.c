/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: CPU reference tensor, inference, and YUV frame path. */

#include "ztensor/ztensor.h"

#include <float.h>
#include <math.h>
#include <string.h>

enum { ZT_TILE = 32, ZT_Q_MAX = 127, ZT_Q8_COLS = 131071 };

static int f32_finite(float x)
{
    uint32_t u;
    memcpy(&u, &x, sizeof u);
    return (u & 0x7f800000u) != 0x7f800000u;
}

static int dbl_finite(double x)
{
    uint64_t u;
    memcpy(&u, &x, sizeof u);
    return (u & 0x7ff0000000000000ull) != 0x7ff0000000000000ull;
}

static int count_bytes(size_t n, size_t elem, size_t *out)
{
    if (elem == 0 || n > SIZE_MAX / elem)
        return 0;
    *out = n * elem;
    return 1;
}

static int addr_end(uintptr_t a, size_t n, uintptr_t *end)
{
    if (n > (size_t)UINTPTR_MAX)
        return 0;
    if ((uintptr_t)n > UINTPTR_MAX - a)
        return 0;
    *end = a + (uintptr_t)n;
    return 1;
}

static int range_ov(const void *p, size_t pn, const void *q, size_t qn)
{
    uintptr_t a, b, ae, be;
    if (pn == 0 || qn == 0 || p == NULL || q == NULL)
        return 0;
    a = (uintptr_t)p;
    b = (uintptr_t)q;
    if (!addr_end(a, pn, &ae) || !addr_end(b, qn, &be))
        return 1;
    return a < be && b < ae;
}

static int finite_n(const float *p, size_t n)
{
    size_t i;
    for (i = 0; i < n; i++) {
        if (!f32_finite(p[i]))
            return 0;
    }
    return 1;
}

static double max_abs_f(const float *p, size_t n)
{
    double m = 0.0;
    size_t i;
    for (i = 0; i < n; i++) {
        double a = (double)p[i];
        if (a < 0.0)
            a = -a;
        if (a > m)
            m = a;
    }
    return m;
}

static int mul_u32(uint32_t a, uint32_t b, size_t *out)
{
    if (a != 0 && (size_t)b > SIZE_MAX / a)
        return 0;
    *out = (size_t)a * (size_t)b;
    return 1;
}

static int mul_size(size_t a, size_t b, size_t *out)
{
    if (a != 0 && b > SIZE_MAX / a)
        return 0;
    *out = a * b;
    return 1;
}

bool ztensor_numel(const uint32_t shape[4], uint32_t rank, size_t *out)
{
    size_t n = 1;
    uint32_t i;
    if (shape == NULL || out == NULL || rank < 1u || rank > 4u)
        return false;
    for (i = 0; i < rank; i++) {
        if (shape[i] == 0 || n > SIZE_MAX / shape[i])
            return false;
        n *= (size_t)shape[i];
    }
    *out = n;
    return true;
}

static int ptr_span_ok(const void *p, size_t bytes)
{
    uintptr_t a = (uintptr_t)p;
    return bytes <= UINTPTR_MAX - a;
}

static void view_shape(uint32_t dst[4], const uint32_t shape[4], uint32_t rank)
{
    uint32_t i;
    for (i = 0; i < 4u; i++)
        dst[i] = (i < rank) ? shape[i] : 0u;
}

bool ztensor_view_bind(struct ztensor_view *v, float *data,
                       const uint32_t shape[4], uint32_t rank)
{
    struct ztensor_cview bound;
    if (v == NULL || !ztensor_cview_bind(&bound, data, shape, rank))
        return false;
    v->data = data;
    v->rank = bound.rank;
    memcpy(v->shape, bound.shape, sizeof v->shape);
    return true;
}

bool ztensor_cview_bind(struct ztensor_cview *v, const float *data,
                        const uint32_t shape[4], uint32_t rank)
{
    size_t n;
    if (v == NULL || data == NULL || shape == NULL)
        return false;
    if (!ztensor_numel(shape, rank, &n))
        return false;
    if (n > SIZE_MAX / sizeof(float) || !ptr_span_ok(data, n * sizeof(float)))
        return false;
    v->data = data;
    v->rank = rank;
    view_shape(v->shape, shape, rank);
    return true;
}

static int gemm_dims(uint32_t m, uint32_t n, uint32_t k,
                     size_t *na, size_t *nb, size_t *nc)
{
    size_t a, b, c;
    if (m == 0 || n == 0 || k == 0)
        return 0;
    if (!mul_u32(m, k, &a) || !mul_u32(k, n, &b) || !mul_u32(m, n, &c))
        return 0;
    if (a > SIZE_MAX / sizeof(float) || b > SIZE_MAX / sizeof(float))
        return 0;
    if (c > SIZE_MAX / sizeof(float))
        return 0;
    *na = a * sizeof(float);
    *nb = b * sizeof(float);
    *nc = c * sizeof(float);
    return 1;
}

static int gemm_alias(const float *a, size_t na, const float *b, size_t nb,
                      const float *c, size_t nc)
{
    if (range_ov(a, na, b, nb))
        return 1;
    if (range_ov(a, na, c, nc))
        return 1;
    if (range_ov(b, nb, c, nc))
        return 1;
    return 0;
}

static int gemm_bound_ok(const float *a, const float *b, const float *c,
                         size_t ea, size_t eb, size_t ec, uint32_t k,
                         float alpha, float beta, int use_c)
{
    double maxa = max_abs_f(a, ea);
    double maxb = max_abs_f(b, eb);
    double maxc = 0.0;
    double bound;
    if (use_c)
        maxc = max_abs_f(c, ec);
    bound = fabs((double)alpha) * (double)k * maxa * maxb;
    bound += fabs((double)beta) * maxc;
    if (!dbl_finite(bound) || bound > (double)FLT_MAX)
        return 0;
    return 1;
}

static void gemm_accum_tile(double *tile, const float *a, const float *b,
                            uint32_t n, uint32_t k,
                            uint32_t i0, uint32_t j0,
                            uint32_t tm, uint32_t tn)
{
    uint32_t i, j, p;
    for (i = 0; i < tm; i++) {
        const float *ar = a + (size_t)(i0 + i) * k;
        for (j = 0; j < tn; j++) {
            double acc = 0.0;
            uint32_t col = j0 + j;
            for (p = 0; p < k; p++)
                acc += (double)ar[p] * (double)b[(size_t)p * n + col];
            tile[(size_t)i * ZT_TILE + j] = acc;
        }
    }
}

static void gemm_store_tile(float *c, const double *tile, uint32_t n,
                            uint32_t i0, uint32_t j0, uint32_t tm, uint32_t tn,
                            double alpha, double beta, int use_c)
{
    uint32_t i, j;
    for (i = 0; i < tm; i++) {
        float *row = c + (size_t)(i0 + i) * n + j0;
        for (j = 0; j < tn; j++) {
            double v = alpha * tile[(size_t)i * ZT_TILE + j];
            if (use_c)
                v += beta * (double)row[j];
            row[j] = (float)v;
        }
    }
}

static void gemm_tiles(float *c, const float *a, const float *b,
                       uint32_t m, uint32_t n, uint32_t k,
                       float alpha, float beta, int use_c)
{
    double tile[ZT_TILE * ZT_TILE];
    double ad = (double)alpha;
    double bd = (double)beta;
    uint32_t i0 = 0;
    while (i0 < m) {
        uint32_t tm = m - i0;
        uint32_t j0 = 0;
        if (tm > (uint32_t)ZT_TILE)
            tm = (uint32_t)ZT_TILE;
        while (j0 < n) {
            uint32_t tn = n - j0;
            if (tn > (uint32_t)ZT_TILE)
                tn = (uint32_t)ZT_TILE;
            gemm_accum_tile(tile, a, b, n, k, i0, j0, tm, tn);
            gemm_store_tile(c, tile, n, i0, j0, tm, tn, ad, bd, use_c);
            j0 += tn;
        }
        i0 += tm;
    }
}

bool ztensor_gemm_f32(float *c, const float *a, const float *b,
                      uint32_t m, uint32_t n, uint32_t k,
                      float alpha, float beta)
{
    size_t na, nb, nc;
    int use_c;
    if (!gemm_dims(m, n, k, &na, &nb, &nc))
        return false;
    if (c == NULL || a == NULL || b == NULL)
        return false;
    if (!f32_finite(alpha) || !f32_finite(beta))
        return false;
    if (gemm_alias(a, na, b, nb, c, nc))
        return false;
    if (!finite_n(a, na / sizeof(float)) || !finite_n(b, nb / sizeof(float)))
        return false;
    use_c = (beta != 0.0f);
    if (use_c && !finite_n(c, nc / sizeof(float)))
        return false;
    if (!gemm_bound_ok(a, b, c, na / sizeof(float), nb / sizeof(float),
                       nc / sizeof(float), k, alpha, beta, use_c))
        return false;
    gemm_tiles(c, a, b, m, n, k, alpha, beta, use_c);
    return true;
}

static int quant_args(int8_t *out, float *scale, const float *x, uint32_t n)
{
    size_t xb, ob;
    if (out == NULL || scale == NULL || x == NULL || n == 0)
        return 0;
    if (!count_bytes(n, sizeof(float), &xb))
        return 0;
    if (!count_bytes(n, sizeof(int8_t), &ob))
        return 0;
    if (range_ov(out, ob, x, xb))
        return 0;
    if (range_ov(scale, sizeof(float), x, xb))
        return 0;
    if (range_ov(scale, sizeof(float), out, ob))
        return 0;
    return 1;
}

static float quant_scale(const float *x, uint32_t n)
{
    double m = max_abs_f(x, n);
    float sc;
    if (m == 0.0)
        return 0.0f;
    sc = (float)(m / 127.0);
    if (!(sc > 0.0f) || !f32_finite(sc))
        return -1.0f;
    return sc;
}

static int8_t quant_one(float x, float scale)
{
    double q;
    long v;
    if (!(scale > 0.0f))
        return 0;
    q = (double)x / (double)scale;
    if (q >= 0.0)
        q += 0.5;
    else
        q -= 0.5;
    v = (long)q;
    if (v > ZT_Q_MAX)
        v = ZT_Q_MAX;
    if (v < -ZT_Q_MAX)
        v = -ZT_Q_MAX;
    return (int8_t)v;
}

bool ztensor_quantize_i8_row(int8_t *out, float *scale,
                             const float *x, uint32_t n)
{
    float sc;
    uint32_t i;
    if (!quant_args(out, scale, x, n))
        return false;
    if (!finite_n(x, n))
        return false;
    sc = quant_scale(x, n);
    if (sc < 0.0f)
        return false;
    for (i = 0; i < n; i++)
        out[i] = quant_one(x[i], sc);
    *scale = sc;
    return true;
}

static int q8_sizes(uint32_t rows, uint32_t cols, size_t *wb, size_t *rb)
{
    size_t n;
    if (rows == 0 || cols == 0 || cols > (uint32_t)ZT_Q8_COLS)
        return 0;
    if (!mul_u32(rows, cols, &n))
        return 0;
    if (!mul_size(n, sizeof(int8_t), wb))
        return 0;
    if (!mul_size(rows, sizeof(float), rb))
        return 0;
    return 1;
}

static int q8_alias(const float *y, size_t yb, const int8_t *w, size_t wb,
                    const float *ws, const int8_t *x, uint32_t cols)
{
    size_t xb;
    if (!count_bytes(cols, sizeof(int8_t), &xb))
        return 1;
    if (range_ov(y, yb, w, wb) || range_ov(y, yb, ws, yb))
        return 1;
    if (range_ov(y, yb, x, xb))
        return 1;
    return 0;
}

static int q8_bound_ok(const float *ws, uint32_t rows, float x_scale, uint32_t cols)
{
    double acc_max = (double)cols * 16384.0;
    double xs = fabs((double)x_scale);
    uint32_t i;
    if (!dbl_finite(xs) || !dbl_finite(acc_max))
        return 0;
    for (i = 0; i < rows; i++) {
        double b = fabs((double)ws[i]) * xs * acc_max;
        if (!dbl_finite(b) || b > (double)FLT_MAX)
            return 0;
    }
    return 1;
}

static int32_t q8_dot(const int8_t *w, const int8_t *x, uint32_t cols)
{
    int32_t acc = 0;
    uint32_t j;
    for (j = 0; j < cols; j++)
        acc += (int32_t)w[j] * (int32_t)x[j];
    return acc;
}

bool ztensor_q8_matvec(float *y, const int8_t *w, const float *w_scale,
                       const int8_t *x, float x_scale,
                       uint32_t rows, uint32_t cols)
{
    size_t wb, rb;
    uint32_t i;
    if (y == NULL || w == NULL || w_scale == NULL || x == NULL)
        return false;
    if (!q8_sizes(rows, cols, &wb, &rb))
        return false;
    if (q8_alias(y, rb, w, wb, w_scale, x, cols))
        return false;
    if (!f32_finite(x_scale) || !finite_n(w_scale, rows))
        return false;
    if (!q8_bound_ok(w_scale, rows, x_scale, cols))
        return false;
    for (i = 0; i < rows; i++) {
        int32_t dot = q8_dot(w + (size_t)i * cols, x, cols);
        double v = (double)w_scale[i] * (double)x_scale * (double)dot;
        y[i] = (float)v;
    }
    return true;
}

static int out_alias(const float *out, const float *a, const float *b, uint32_t n)
{
    size_t bytes;
    if (!count_bytes(n, sizeof(float), &bytes))
        return 1;
    if (range_ov(out, bytes, a, bytes))
        return 1;
    if (b != NULL && range_ov(out, bytes, b, bytes))
        return 1;
    return 0;
}

static int same_or_apart(const float *out, const float *x, uint32_t n)
{
    size_t bytes;
    if (!count_bytes(n, sizeof(float), &bytes))
        return 0;
    if (out == x)
        return ptr_span_ok(out, bytes);
    return !range_ov(out, bytes, x, bytes);
}

static double rms_inv(const float *x, uint32_t n, float eps)
{
    double amax = max_abs_f(x, n);
    double ss = 0.0;
    double mean;
    uint32_t i;
    if (amax > 0.0) {
        double inva = 1.0 / amax;
        for (i = 0; i < n; i++) {
            double t = (double)x[i] * inva;
            ss += t * t;
        }
    }
    mean = (amax * amax * ss) / (double)n + (double)eps;
    if (!(mean > 0.0) || !dbl_finite(mean))
        return 0.0;
    return 1.0 / sqrt(mean);
}

bool ztensor_rmsnorm(float *out, const float *x, const float *weight,
                     uint32_t n, float eps)
{
    double inv;
    uint32_t i;
    if (out == NULL || x == NULL || weight == NULL || n == 0)
        return false;
    if (!f32_finite(eps) || !(eps > 0.0f))
        return false;
    if (out_alias(out, x, weight, n))
        return false;
    if (!finite_n(x, n) || !finite_n(weight, n))
        return false;
    inv = rms_inv(x, n, eps);
    if (!(inv > 0.0) || !dbl_finite(inv))
        return false;
    for (i = 0; i < n; i++) {
        float y = (float)((double)x[i] * inv * (double)weight[i]);
        if (!f32_finite(y))
            return false;
    }
    for (i = 0; i < n; i++)
        out[i] = (float)((double)x[i] * inv * (double)weight[i]);
    return true;
}

static float softmax_max(const float *x, uint32_t n)
{
    float m = x[0];
    uint32_t i;
    for (i = 1; i < n; i++) {
        if (x[i] > m)
            m = x[i];
    }
    return m;
}

static double softmax_sum(const float *x, uint32_t n, float m)
{
    double s = 0.0;
    uint32_t i;
    for (i = 0; i < n; i++)
        s += exp((double)x[i] - (double)m);
    return s;
}

static void softmax_store(float *out, const float *x, uint32_t n,
                          float m, double inv)
{
    uint32_t i;
    for (i = 0; i < n; i++)
        out[i] = (float)(exp((double)x[i] - (double)m) * inv);
}

bool ztensor_softmax(float *out, const float *x, uint32_t n)
{
    size_t bytes;
    float m;
    double sum, inv;
    if (out == NULL || x == NULL || n == 0)
        return false;
    if (!count_bytes(n, sizeof(float), &bytes))
        return false;
    if (!same_or_apart(out, x, n))
        return false;
    if (!finite_n(x, n))
        return false;
    m = softmax_max(x, n);
    sum = softmax_sum(x, n, m);
    if (!(sum > 0.0) || !dbl_finite(sum))
        return false;
    inv = 1.0 / sum;
    softmax_store(out, x, n, m, inv);
    return true;
}

static double sigmoid_d(double g)
{
    double e;
    if (g >= 0.0) {
        e = exp(-g);
        return 1.0 / (1.0 + e);
    }
    e = exp(g);
    return e / (1.0 + e);
}

static double silu_one(float gate, float up)
{
    return (double)gate * sigmoid_d((double)gate) * (double)up;
}

bool ztensor_silu_mul(float *out, const float *gate, const float *up, uint32_t n)
{
    uint32_t i;
    if (out == NULL || gate == NULL || up == NULL || n == 0)
        return false;
    if (out_alias(out, gate, up, n))
        return false;
    if (!finite_n(gate, n) || !finite_n(up, n))
        return false;
    for (i = 0; i < n; i++) {
        float y = (float)silu_one(gate[i], up[i]);
        if (!f32_finite(y))
            return false;
    }
    for (i = 0; i < n; i++)
        out[i] = (float)silu_one(gate[i], up[i]);
    return true;
}

static int rope_args(const float *vec, uint32_t dim, float theta)
{
    size_t bytes;
    if (vec == NULL)
        return 0;
    if (dim < 2u || (dim & 1u) != 0u)
        return 0;
    if (!count_bytes(dim, sizeof(float), &bytes) || !ptr_span_ok(vec, bytes))
        return 0;
    if (!f32_finite(theta) || !(theta > 1.0f))
        return 0;
    return 1;
}

static int rope_angles_ok(uint32_t dim, uint32_t pos, float theta)
{
    double ln = log((double)theta);
    uint32_t half = dim / 2u;
    uint32_t i;
    if (!dbl_finite(ln))
        return 0;
    for (i = 0; i < half; i++) {
        double freq = exp(-ln * (double)i / (double)half);
        double ang = (double)pos * freq;
        if (!dbl_finite(freq) || !dbl_finite(ang))
            return 0;
    }
    return 1;
}

static int rope_range_ok(const float *v, uint32_t n)
{
    double lim = (double)FLT_MAX / 1.41421356237;
    uint32_t i;
    for (i = 0; i < n; i++) {
        double a = fabs((double)v[i]);
        if (a > lim)
            return 0;
    }
    return 1;
}

static void rope_store(float *vec, uint32_t dim, uint32_t pos, float theta)
{
    double ln = log((double)theta);
    uint32_t half = dim / 2u;
    uint32_t i;
    for (i = 0; i < half; i++) {
        double freq = exp(-ln * (double)i / (double)half);
        double ang = (double)pos * freq;
        double c = cos(ang);
        double s = sin(ang);
        double x0 = (double)vec[i];
        double x1 = (double)vec[half + i];
        vec[i] = (float)(x0 * c - x1 * s);
        vec[half + i] = (float)(x0 * s + x1 * c);
    }
}

bool ztensor_rope_apply(float *vec, uint32_t dim, uint32_t pos, float theta_base)
{
    if (!rope_args(vec, dim, theta_base))
        return false;
    if (!finite_n(vec, dim))
        return false;
    if (!rope_angles_ok(dim, pos, theta_base))
        return false;
    if (!rope_range_ok(vec, dim))
        return false;
    rope_store(vec, dim, pos, theta_base);
    return true;
}

static double dot_f(const float *a, const float *b, uint32_t n)
{
    double s = 0.0;
    uint32_t i;
    for (i = 0; i < n; i++)
        s += (double)a[i] * (double)b[i];
    return s;
}

static int attn_sizes(uint32_t seq, uint32_t dim, size_t *kv, size_t *hd)
{
    size_t n;
    if (seq == 0 || dim == 0)
        return 0;
    if (!mul_u32(seq, dim, &n))
        return 0;
    if (!mul_size(n, sizeof(float), kv))
        return 0;
    if (!mul_size(dim, sizeof(float), hd))
        return 0;
    return 1;
}

static int attn_alias(const float *out, const float *q, const float *k,
                      const float *v, float *scores,
                      size_t hd, size_t kv, size_t sb)
{
    if (range_ov(out, hd, q, hd) || range_ov(out, hd, k, kv))
        return 1;
    if (range_ov(out, hd, v, kv) || range_ov(out, hd, scores, sb))
        return 1;
    if (range_ov(scores, sb, q, hd) || range_ov(scores, sb, k, kv))
        return 1;
    if (range_ov(scores, sb, v, kv))
        return 1;
    return 0;
}

static double attn_logit(const float *q, const float *k, uint32_t dim,
                         uint32_t t, double scale)
{
    double d = dot_f(q, k + (size_t)t * dim, dim);
    return d * scale;
}

static int attn_scores(float *scores, const float *q, const float *k,
                       uint32_t seq, uint32_t dim, double *sum_out)
{
    double scale = 1.0 / sqrt((double)dim);
    double max_logit = attn_logit(q, k, dim, 0u, scale);
    double sum = 0.0;
    uint32_t t;
    if (!dbl_finite(max_logit))
        return 0;
    for (t = 1; t < seq; t++) {
        double logit = attn_logit(q, k, dim, t, scale);
        if (!dbl_finite(logit))
            return 0;
        if (logit > max_logit)
            max_logit = logit;
    }
    for (t = 0; t < seq; t++) {
        double logit = attn_logit(q, k, dim, t, scale);
        float e = (float)exp(logit - max_logit);
        if (!dbl_finite(logit) || !f32_finite(e))
            return 0;
        scores[t] = e;
        sum += (double)e;
    }
    if (!(sum > 0.0) || !dbl_finite(sum))
        return 0;
    *sum_out = sum;
    return 1;
}

static int attn_mix(float *out, const float *scores, const float *v,
                    uint32_t seq, uint32_t dim, double sum)
{
    uint32_t d, t;
    for (d = 0; d < dim; d++) {
        double acc = 0.0;
        for (t = 0; t < seq; t++)
            acc += (double)scores[t] * (double)v[(size_t)t * dim + d];
        acc /= sum;
        if (!dbl_finite(acc) || !f32_finite((float)acc))
            return 0;
        if (out != NULL)
            out[d] = (float)acc;
    }
    return 1;
}

bool ztensor_causal_attention_head(float *out, const float *q,
                                   const float *k_cache, const float *v_cache,
                                   uint32_t seq_len, uint32_t head_dim,
                                   float *scores_scratch)
{
    size_t kv, hd, sb;
    double sum;
    if (out == NULL || q == NULL || k_cache == NULL || v_cache == NULL)
        return false;
    if (scores_scratch == NULL)
        return false;
    if (!attn_sizes(seq_len, head_dim, &kv, &hd))
        return false;
    if (!count_bytes(seq_len, sizeof(float), &sb))
        return false;
    if (attn_alias(out, q, k_cache, v_cache, scores_scratch, hd, kv, sb))
        return false;
    if (!finite_n(q, head_dim) || !finite_n(k_cache, kv / sizeof(float)))
        return false;
    if (!finite_n(v_cache, kv / sizeof(float)))
        return false;
    if (!attn_scores(scores_scratch, q, k_cache, seq_len, head_dim, &sum))
        return false;
    if (!attn_mix(NULL, scores_scratch, v_cache, seq_len, head_dim, sum))
        return false;
    return attn_mix(out, scores_scratch, v_cache, seq_len, head_dim, sum);
}

enum {
    ZM_YR = 13933,
    ZM_YG = 46871,
    ZM_YB = 4732,
    ZM_CB = 35318,
    ZM_CR = 41615,
    ZM_R_FROM_CR = 103206,
    ZM_B_FROM_CB = 121609,
    ZM_G_FROM_CB = 12276,
    ZM_G_FROM_CR = 30679
};

static uint8_t u8_clamp(int32_t v)
{
    return v < 0 ? 0 : v > UINT8_MAX ? UINT8_MAX : (uint8_t)v;
}

static int32_t q16_mul(int32_t delta, int32_t coef)
{
    int64_t p = (int64_t)delta * (int64_t)coef;
    if (p >= 0)
        return (int32_t)((p + 32768) / 65536);
    return (int32_t)(-((-p + 32768) / 65536));
}

static uint8_t luma709(uint8_t r, uint8_t g, uint8_t b)
{
    int32_t y = (ZM_YR * (int32_t)r + ZM_YG * (int32_t)g
                 + ZM_YB * (int32_t)b + 32768) >> 16;
    return u8_clamp(y);
}

static uint8_t chroma_cb(uint8_t b, uint8_t y)
{
    int32_t v = q16_mul((int32_t)b - (int32_t)y, ZM_CB) + 128;
    return u8_clamp(v);
}

static uint8_t chroma_cr(uint8_t r, uint8_t y)
{
    int32_t v = q16_mul((int32_t)r - (int32_t)y, ZM_CR) + 128;
    return u8_clamp(v);
}

static int yuv_dims(uint32_t w, uint32_t h, size_t *np, size_t *nc, size_t *nb)
{
    size_t pix, chroma, cw, ch;
    if (w < 2u || h < 2u || (w & 1u) || (h & 1u))
        return 0;
    if (!mul_u32(w, h, &pix))
        return 0;
    if (pix > SIZE_MAX / 4u)
        return 0;
    cw = (size_t)w / 2u;
    ch = (size_t)h / 2u;
    if (cw > SIZE_MAX / ch)
        return 0;
    chroma = cw * ch;
    *np = pix;
    *nc = chroma;
    *nb = pix * 4u;
    return 1;
}

static int yuv_caps(size_t y_cap, size_t u_cap, size_t v_cap, size_t rgba_cap,
                    size_t np, size_t nc, size_t nb)
{
    if (y_cap < np)
        return 0;
    if (u_cap < nc || v_cap < nc)
        return 0;
    if (rgba_cap < nb)
        return 0;
    return 1;
}

static void yuv_store_pair(uint8_t *y, uint8_t *u, uint8_t *v,
                           const uint8_t *rgba, uint32_t w, uint32_t cw,
                           uint32_t x, uint32_t row)
{
    int32_t cbs = 0;
    int32_t crs = 0;
    uint32_t k;
    for (k = 0; k < 4u; k++) {
        uint32_t dx = k & 1u;
        uint32_t dy = k >> 1;
        const uint8_t *p = rgba + (((size_t)row + dy) * w + x + dx) * 4u;
        uint8_t yy = luma709(p[0], p[1], p[2]);
        cbs += chroma_cb(p[2], yy);
        crs += chroma_cr(p[0], yy);
        y[((size_t)row + dy) * w + x + dx] = yy;
    }
    u[(size_t)(row / 2u) * cw + (x / 2u)] = (uint8_t)((cbs + 2) / 4);
    v[(size_t)(row / 2u) * cw + (x / 2u)] = (uint8_t)((crs + 2) / 4);
}

static void yuv_encode(uint8_t *y, uint8_t *u, uint8_t *v,
                       const uint8_t *rgba, uint32_t w, uint32_t h)
{
    uint32_t cw = w / 2u;
    for (uint32_t row = 0; row < h; row += 2u)
        for (uint32_t x = 0; x < w; x += 2u)
            yuv_store_pair(y, u, v, rgba, w, cw, x, row);
}

static void rgb_from_yuv(uint8_t *dst, uint8_t y, uint8_t u, uint8_t v)
{
    int32_t cb = (int32_t)u - 128;
    int32_t cr = (int32_t)v - 128;
    int32_t r = (int32_t)y + q16_mul(cr, ZM_R_FROM_CR);
    int32_t g = (int32_t)y - q16_mul(cb, ZM_G_FROM_CB) - q16_mul(cr, ZM_G_FROM_CR);
    int32_t b = (int32_t)y + q16_mul(cb, ZM_B_FROM_CB);
    dst[0] = u8_clamp(r);
    dst[1] = u8_clamp(g);
    dst[2] = u8_clamp(b);
    dst[3] = 255;
}

static void yuv_load_pair(uint8_t *rgba, const uint8_t *y, const uint8_t *u,
                          const uint8_t *v, uint32_t w, uint32_t cw,
                          uint32_t x, uint32_t row)
{
    size_t ci = (size_t)(row / 2u) * cw + (x / 2u);
    uint32_t k;
    for (k = 0; k < 4u; k++) {
        uint32_t dx = k & 1u;
        uint32_t dy = k >> 1;
        size_t yi = ((size_t)row + dy) * w + x + dx;
        uint8_t *dst = rgba + yi * 4u;
        rgb_from_yuv(dst, y[yi], u[ci], v[ci]);
    }
}

static void yuv_decode(uint8_t *rgba, const uint8_t *y, const uint8_t *u,
                       const uint8_t *v, uint32_t w, uint32_t h)
{
    uint32_t cw = w / 2u;
    uint32_t ch = h / 2u;
    for (uint32_t cy = 0; cy < ch; cy++)
        for (uint32_t cx = 0; cx < cw; cx++)
            yuv_load_pair(rgba, y, u, v, w, cw, 2u * cx, 2u * cy);
}

static int yuv_ptrs(const void *a, const void *b, const void *c, const void *d)
{
    return a != NULL && b != NULL && c != NULL && d != NULL;
}

static int yuv_alias(const void *rgba, size_t nb, const void *y, size_t np,
                     const void *u, const void *v, size_t nc)
{
    if (range_ov(rgba, nb, y, np) || range_ov(rgba, nb, u, nc))
        return 1;
    if (range_ov(rgba, nb, v, nc) || range_ov(y, np, u, nc))
        return 1;
    return range_ov(y, np, v, nc) || range_ov(u, nc, v, nc);
}

static bool yuv_buffers_ok(const uint8_t *y, const uint8_t *u, const uint8_t *v,
                           size_t y_cap, size_t u_cap, size_t v_cap,
                           const uint8_t *rgba, size_t rgba_cap,
                           uint32_t width, uint32_t height)
{
    size_t np, nc, nb;
    return yuv_ptrs(y, u, v, rgba)
        && yuv_dims(width, height, &np, &nc, &nb)
        && yuv_caps(y_cap, u_cap, v_cap, rgba_cap, np, nc, nb)
        && !yuv_alias(rgba, nb, y, np, u, v, nc);
}

bool zmedia_rgba_to_yuv420p(uint8_t *y, uint8_t *u, uint8_t *v,
                            size_t y_cap, size_t u_cap, size_t v_cap,
                            const uint8_t *rgba, size_t rgba_cap,
                            uint32_t width, uint32_t height)
{
    if (!yuv_buffers_ok(y, u, v, y_cap, u_cap, v_cap, rgba, rgba_cap, width, height))
        return false;
    yuv_encode(y, u, v, rgba, width, height);
    return true;
}

bool zmedia_yuv420p_to_rgba(uint8_t *rgba, size_t rgba_cap,
                            const uint8_t *y, const uint8_t *u, const uint8_t *v,
                            size_t y_cap, size_t u_cap, size_t v_cap,
                            uint32_t width, uint32_t height)
{
    if (!yuv_buffers_ok(y, u, v, y_cap, u_cap, v_cap, rgba, rgba_cap, width, height))
        return false;
    yuv_decode(rgba, y, u, v, width, height);
    return true;
}

bool zmedia_ring_init(struct zmedia_frame_ring *ring,
                      struct zmedia_frame *slots, uint32_t cap)
{
    size_t slots_bytes;
    if (ring == NULL || slots == NULL || cap == 0)
        return false;
    if (!count_bytes(cap, sizeof(*slots), &slots_bytes))
        return false;
    if (range_ov(ring, sizeof(*ring), slots, slots_bytes))
        return false;
    ring->slots = slots;
    ring->cap = cap;
    ring->head = 0;
    ring->tail = 0;
    ring->count = 0;
    ring->drop_count = 0;
    ring->last_pts_us = 0;
    ring->have_pts = 0;
    return true;
}

static int ring_ready(const struct zmedia_frame_ring *ring,
                      const struct zmedia_frame *frame)
{
    if (ring == NULL || ring->slots == NULL || ring->cap == 0)
        return 0;
    if (frame == NULL || frame->pts_us < 0 || frame->keyframe > 1u)
        return 0;
    if (ring->have_pts && frame->pts_us <= ring->last_pts_us)
        return 0;
    return 1;
}

bool zmedia_ring_push(struct zmedia_frame_ring *ring,
                      const struct zmedia_frame *frame)
{
    if (!ring_ready(ring, frame))
        return false;
    if (ring->count == ring->cap) {
        if (ring->drop_count < UINT64_MAX)
            ring->drop_count++;
        return false;
    }
    ring->slots[ring->tail] = *frame;
    ring->tail++;
    if (ring->tail == ring->cap)
        ring->tail = 0;
    ring->count++;
    ring->last_pts_us = frame->pts_us;
    ring->have_pts = 1;
    return true;
}

bool zmedia_ring_pop(struct zmedia_frame_ring *ring, struct zmedia_frame *out)
{
    if (ring == NULL || out == NULL || ring->count == 0)
        return false;
    *out = ring->slots[ring->head];
    ring->head++;
    if (ring->head == ring->cap)
        ring->head = 0;
    ring->count--;
    return true;
}

uint32_t zmedia_ring_count(const struct zmedia_frame_ring *ring)
{
    if (ring == NULL)
        return 0;
    return ring->count;
}

uint64_t zmedia_ring_drops(const struct zmedia_frame_ring *ring)
{
    if (ring == NULL)
        return 0;
    return ring->drop_count;
}
