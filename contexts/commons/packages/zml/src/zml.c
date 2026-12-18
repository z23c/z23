/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "zml/zml.h"
#include <float.h>
#include <math.h>
#include <string.h>

static_assert(sizeof(float) == 4 && FLT_RADIX == 2 && FLT_MANT_DIG == 24 && FLT_MAX_EXP == 128);
static_assert(DBL_MAX_EXP >= 1024 && DBL_MANT_DIG >= 53);

static uint32_t round_even(uint32_t v, unsigned shift)
{
    uint32_t half = UINT32_C(1) << (shift - 1);
    return (v + half - 1 + ((v >> shift) & 1u)) >> shift;
}

uint16_t zml_f32_to_f16(float x)
{
    uint32_t bits;
    memcpy(&bits, &x, sizeof bits);
    uint16_t sign = (bits >> 16) & 0x8000u;
    int e = (int)((bits >> 23) & 255) - 127;
    uint32_t f = bits & 0x7fffffu;
    if (e == 128 && f)
        return sign | 0x7c00u | ((f >> 13) ? (f >> 13) : 1u);
    if (e > 15)
        return sign | 0x7c00u;
    if (e < -25)
        return sign;
    if (e < -14)
        return sign | round_even(f | 0x800000u, (unsigned)(-e - 1));
    /* Addition lets a rounded fraction carry into the exponent. */
    return sign | (((uint32_t)(e + 15) << 10) + round_even(f, 13));
}

float zml_f16_to_f32(uint16_t h)
{
    uint32_t e = (h >> 10) & 31u, f = h & 1023u;
    if (e == 0 && f) {
        e = 113;
        while (f < 1024) {
            f <<= 1;
            --e;
        }
        f -= 1024;
    } else if (e == 31)
        e = 255;
    else if (e)
        e += 112;
    uint32_t bits = ((uint32_t)(h & 0x8000u) << 16) | (e << 23) | (f << 13);
    float x;
    memcpy(&x, &bits, sizeof x);
    return x;
}

static bool clear_output(void *p, size_t n, size_t unit)
{
    if (!p || !n || n > SIZE_MAX / unit)
        return false;
    memset(p, 0, n * unit);
    return true;
}

static bool finite_row(const float *x, size_t n)
{
    if (!x || !n || n > SIZE_MAX / sizeof *x)
        return false;
    for (size_t i = 0; i < n; i++)
        if (!isfinite(x[i]))
            return false;
    return true;
}

static bool layout(size_t n, unsigned mode, size_t count)
{
    if (!n || n > SIZE_MAX / sizeof(float))
        return false;
    if (mode == ZML_TENSOR)
        return count == 1;
    return mode == ZML_BLOCK && count == 1 + (n - 1) / ZML_BLOCK;
}

static float restore(int8_t q, double scale)
{
    double v = q * scale;
    return (float)fmax(-FLT_MAX, fmin(FLT_MAX, v));
}

static double quant_block(const float *x, size_t n, int8_t *q, zml_error *error)
{
    double peak = 0;
    for (size_t i = 0; i < n; i++)
        peak = fmax(peak, fabs(x[i]));
    double scale = peak / 127;
    for (size_t i = 0; i < n; i++) {
        q[i] = scale ? (int8_t)round(x[i] / scale) : 0;
        double diff = (double)x[i] - restore(q[i], scale);
        error->max_abs = fmax(error->max_abs, fabs(diff));
        error->rms += diff * diff;
    }
    return scale;
}

bool zml_quant_i8(const float *x, size_t n, unsigned mode, int8_t *q, double *scales, size_t count,
                  zml_error *error)
{
    if (error)
        *error = (zml_error){0};
    bool ready = clear_output(scales, count, sizeof *scales);
    if (n > SIZE_MAX / sizeof *x || !clear_output(q, n, sizeof *q))
        return false;
    if (!ready || !error || !layout(n, mode, count) || !finite_row(x, n))
        return false;
    size_t stride = mode ? mode : n;
    for (size_t b = 0; b < count; b++) {
        size_t i = b * stride;
        scales[b] = quant_block(x + i, n - i < stride ? n - i : stride, q + i, error);
    }
    error->rms = sqrt(error->rms / n);
    return true;
}

bool zml_dequant_i8(const int8_t *q, size_t n, unsigned mode, const double *scales, size_t count,
                    float *out)
{
    if (!clear_output(out, n, sizeof *out) || !q || !scales || !layout(n, mode, count))
        return false;
    for (size_t b = 0; b < count; b++)
        if (!isfinite(scales[b]) || scales[b] < 0 || scales[b] > FLT_MAX / 127.0)
            return false;
    for (size_t i = 0; i < n; i++)
        if (q[i] == INT8_MIN)
            return false;
    for (size_t i = 0; i < n; i++)
        out[i] = restore(q[i], scales[mode ? i / mode : 0]);
    return true;
}

static uint64_t read_le(const uint8_t *p, unsigned n)
{
    uint64_t v = 0;
    while (n)
        v = (v << 8) | p[--n];
    return v;
}

static void write_le(uint8_t *p, uint64_t v, unsigned n)
{
    for (unsigned i = 0; i < n; i++, v >>= 8)
        p[i] = (uint8_t)v;
}

static bool valid_name(const char *s)
{
    size_t i = 0;
    while (i < 32 && s[i]) {
        if (s[i] < 33 || s[i] > 126)
            return false;
        i++;
    }
    if (!i || i == 32)
        return false;
    for (; i < 32; i++)
        if (s[i])
            return false;
    return true;
}

static bool valid_tensor(const zml_tensor *t, size_t payload)
{
    if (!valid_name(t->name) || !t->ndims || t->ndims > 4)
        return false;
    uint64_t bytes;
    switch (t->dtype) {
    case ZML_F32:
        bytes = 4;
        break;
    case ZML_F16:
        bytes = 2;
        break;
    case ZML_I8:
        bytes = 1;
        break;
    default:
        return false;
    }
    for (unsigned i = 0; i < t->ndims; i++) {
        if (!t->shape[i] || bytes > UINT64_MAX / t->shape[i])
            return false;
        bytes *= t->shape[i];
    }
    for (unsigned i = t->ndims; i < 4; i++)
        if (t->shape[i])
            return false;
    return bytes == t->byte_len && t->byte_offset <= payload && bytes <= payload - t->byte_offset;
}

static size_t header_size(uint32_t count, size_t size)
{
    if (!count || count > ZML_MAX_TENSORS)
        return 0;
    size_t n = ZML_PREFIX + ZML_RECORD * count;
    return n <= size ? n : 0;
}

static bool valid_model(const zml_model *m, size_t payload)
{
    for (uint32_t i = 0; i < m->count; i++) {
        const zml_tensor *a = &m->tensors[i];
        if (!valid_tensor(a, payload))
            return false;
        for (uint32_t j = 0; j < i; j++) {
            const zml_tensor *b = &m->tensors[j];
            if (!strcmp(a->name, b->name))
                return false;
            if (a->byte_offset < b->byte_offset + b->byte_len &&
                b->byte_offset < a->byte_offset + a->byte_len)
                return false;
        }
    }
    return true;
}

bool zml_model_header_encode(const zml_model *m, uint8_t *bytes, size_t size)
{
    size_t len = m ? header_size(m->count, size) : 0;
    if (!bytes)
        return false;
    if (!len || !valid_model(m, size - len)) {
        memset(bytes, 0, size);
        return false;
    }
    memcpy(bytes, "ZML\0", 4);
    write_le(bytes + 4, 1, 4);
    write_le(bytes + 8, m->count, 4);
    write_le(bytes + 12, len, 4);
    for (uint32_t i = 0; i < m->count; i++) {
        uint8_t *p = bytes + ZML_PREFIX + i * ZML_RECORD;
        const zml_tensor *t = &m->tensors[i];
        memcpy(p, t->name, 32);
        write_le(p + 32, t->dtype, 4);
        write_le(p + 36, t->ndims, 4);
        for (unsigned d = 0; d < 4; d++)
            write_le(p + 40 + 4 * d, t->shape[d], 4);
        write_le(p + 56, t->byte_offset, 8);
        write_le(p + 64, t->byte_len, 8);
    }
    return true;
}

bool zml_model_header_parse(const uint8_t *bytes, size_t size, zml_model *m)
{
    if (!clear_output(m, 1, sizeof *m) || !bytes || size < ZML_PREFIX)
        return false;
    if (memcmp(bytes, "ZML\0", 4) || read_le(bytes + 4, 4) != 1)
        return false;
    uint32_t count = (uint32_t)read_le(bytes + 8, 4);
    size_t len = header_size(count, size);
    if (!len || read_le(bytes + 12, 4) != len)
        return false;
    m->count = count;
    for (uint32_t i = 0; i < count; i++) {
        const uint8_t *p = bytes + ZML_PREFIX + i * ZML_RECORD;
        zml_tensor *t = &m->tensors[i];
        memcpy(t->name, p, 32);
        t->dtype = (uint32_t)read_le(p + 32, 4);
        t->ndims = (uint32_t)read_le(p + 36, 4);
        for (unsigned d = 0; d < 4; d++)
            t->shape[d] = (uint32_t)read_le(p + 40 + 4 * d, 4);
        t->byte_offset = read_le(p + 56, 8);
        t->byte_len = read_le(p + 64, 8);
    }
    if (valid_model(m, size - len))
        return true;
    memset(m, 0, sizeof *m);
    return false;
}

bool zml_silu(float x, float *out)
{
    if (!clear_output(out, 1, sizeof *out) || !isfinite(x))
        return false;
    double e = exp(-fabs(x));
    *out = (float)(x * (x < 0 ? e : 1.0) / (1 + e));
    return true;
}

bool zml_gelu(float x, float *out)
{
    if (!clear_output(out, 1, sizeof *out) || !isfinite(x))
        return false;
    double v = x;
    *out = (float)(0.5 * v * (1 + tanh(0.7978845608028654 * (v + 0.044715 * v * v * v))));
    return true;
}

static bool normalize(const float *x, size_t n, float eps, float *out, bool center)
{
    if (!clear_output(out, n, sizeof *out) || !finite_row(x, n) || !isfinite(eps) || eps < 0)
        return false;
    double mean = 0, sum = 0;
    if (center) {
        for (size_t i = 0; i < n; i++)
            mean += x[i];
        mean /= n;
    }
    for (size_t i = 0; i < n; i++) {
        double d = x[i] - mean;
        sum += d * d;
    }
    double divisor = sqrt(sum / n + eps);
    if (!divisor)
        return false;
    for (size_t i = 0; i < n; i++)
        out[i] = (float)((x[i] - mean) / divisor);
    return true;
}

bool zml_rmsnorm(const float *x, size_t n, float eps, float *out)
{
    return normalize(x, n, eps, out, false);
}

bool zml_layernorm(const float *x, size_t n, float eps, float *out)
{
    return normalize(x, n, eps, out, true);
}

static void softmax_row(const double *x, size_t n, double *out)
{
    double peak = x[0], sum = 0;
    for (size_t i = 1; i < n; i++)
        peak = fmax(peak, x[i]);
    for (size_t i = 0; i < n; i++) {
        /* Avoid even a subtraction overflow across opposite extremes. */
        out[i] = (peak > DBL_MAX / 2 && x[i] < 0) || (peak > 0 && x[i] < -DBL_MAX / 2)
                     ? 0
                     : exp(x[i] - peak);
        sum += out[i];
    }
    for (size_t i = 0; i < n; i++)
        out[i] /= sum;
}

bool zml_softmax(const double *x, size_t n, double *out)
{
    if (!clear_output(out, n, sizeof *out) || !x)
        return false;
    for (size_t i = 0; i < n; i++)
        if (!isfinite(x[i]))
            return false;
    softmax_row(x, n, out);
    return true;
}

bool zml_rope_apply(const float *x, size_t n, uint32_t position, float *out)
{
    if (!clear_output(out, n, sizeof *out) || n % 2 || !finite_row(x, n))
        return false;
    for (size_t i = 0; i < n; i += 2) {
        double angle = position * pow(10000.0, -(double)i / n);
        double c = cos(angle), s = sin(angle);
        double a = c * x[i] - s * x[i + 1], b = s * x[i] + c * x[i + 1];
        if (fabs(a) > FLT_MAX || fabs(b) > FLT_MAX) {
            memset(out, 0, n * sizeof *out);
            return false;
        }
        out[i] = (float)a;
        out[i + 1] = (float)b;
    }
    return true;
}

static bool dimensions(size_t rows, size_t width)
{
    return rows && width && rows <= SIZE_MAX / sizeof(double) &&
           rows <= SIZE_MAX / sizeof(float) / width;
}

static void attend(const float *query, const float *keys, const float *values, size_t rows,
                   size_t width, double *scores, float *out)
{
    double scale = 1 / sqrt((double)width);
    for (size_t r = 0; r < rows; r++) {
        double dot = 0;
        for (size_t i = 0; i < width; i++)
            dot += (double)query[i] * keys[r * width + i];
        scores[r] = dot * scale;
    }
    softmax_row(scores, rows, scores);
    for (size_t i = 0; i < width; i++) {
        double v = 0;
        for (size_t r = 0; r < rows; r++)
            v += scores[r] * values[r * width + i];
        /* Convex combination can stray beyond the endpoint by roundoff. */
        out[i] = (float)fmin(FLT_MAX, fmax(-FLT_MAX, v));
    }
}

bool zml_attention_sdpa(const float *q, const float *k, const float *v, size_t steps, size_t width,
                        double *scratch, float *out)
{
    if (!dimensions(steps, width))
        return false;
    size_t n = steps * width;
    bool ready = clear_output(scratch, steps, sizeof *scratch);
    if (!clear_output(out, n, sizeof *out) || !ready)
        return false;
    if (!finite_row(q, n) || !finite_row(k, n) || !finite_row(v, n))
        return false;
    for (size_t r = 0; r < steps; r++)
        attend(q + r * width, k, v, r + 1, width, scratch, out + r * width);
    return true;
}

static bool valid_cache(const zml_kv *cache)
{
    return cache && cache->keys && cache->values && cache->used <= cache->capacity &&
           dimensions(cache->capacity, cache->width);
}

bool zml_kv_append(zml_kv *cache, const float *key, const float *value)
{
    if (!valid_cache(cache) || cache->used == cache->capacity)
        return false;
    size_t n = cache->width;
    if (!finite_row(key, n) || !finite_row(value, n))
        return false;
    size_t offset = cache->used * n;
    memcpy(cache->keys + offset, key, n * sizeof *key);
    memcpy(cache->values + offset, value, n * sizeof *value);
    cache->used++;
    return true;
}

bool zml_kv_attend(const zml_kv *cache, const float *query, double *scratch, float *out)
{
    if (!cache || !clear_output(out, cache->width, sizeof *out))
        return false;
    if (!valid_cache(cache) || !clear_output(scratch, cache->used, sizeof *scratch))
        return false;
    size_t n = cache->used * cache->width;
    if (!finite_row(query, cache->width) || !finite_row(cache->keys, n) ||
        !finite_row(cache->values, n))
        return false;
    attend(query, cache->keys, cache->values, cache->used, cache->width, scratch, out);
    return true;
}
