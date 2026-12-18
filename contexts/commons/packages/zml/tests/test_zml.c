/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "zml/zml.h"
#include <assert.h>
#include <float.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

static uint64_t digest = UINT64_C(14695981039346656037);
static void hash_bytes(const void *ptr, size_t n)
{
    const unsigned char *bytes = ptr;
    for (size_t i = 0; i < n; i++)
        digest = (digest ^ bytes[i]) * UINT64_C(1099511628211);
}

static bool zeroed(const void *ptr, size_t n)
{
    const unsigned char *p = ptr;
    for (size_t i = 0; i < n; i++)
        if (p[i])
            return false;
    return true;
}

static void half_tests(void)
{
    const float x[] = {0, -0.0f, 1, -2.5f, 65504, 0x1p-24f, 0x1p-14f, INFINITY, -INFINITY};
    const uint16_t h[] = {0, 0x8000, 0x3c00, 0xc100, 0x7bff, 1, 0x400, 0x7c00, 0xfc00};
    for (size_t i = 0; i < sizeof h / sizeof *h; i++) {
        assert(zml_f32_to_f16(x[i]) == h[i]);
        float y = zml_f16_to_f32(h[i]);
        assert(!memcmp(&y, x + i, sizeof y));
    }
    assert(isnan(zml_f16_to_f32(zml_f32_to_f16(NAN))));
    assert(zml_f32_to_f16(0x1p-25f) == 0);
    assert(zml_f32_to_f16(0x1.8p-24f) == 2);
    assert(zml_f32_to_f16(1 + 0x1p-11f) == 0x3c00);
    assert(zml_f32_to_f16(65520) == 0x7c00);
    for (uint32_t i = 0; i <= UINT16_MAX; i++) {
        float f = zml_f16_to_f32((uint16_t)i);
        assert(zml_f32_to_f16(f) == i);
        hash_bytes(&f, sizeof f);
    }
}

static void quant_tests(unsigned mode)
{
    enum { N = 257 };
    float x[N], out[N];
    int8_t q[N];
    double scales[9];
    size_t count = mode ? 9 : 1;
    zml_error e;
    for (size_t i = 0; i < N; i++)
        x[i] = (float)sin(0.08 * i);
    assert(zml_quant_i8(x, N, mode, q, scales, count, &e));
    assert(zml_dequant_i8(q, N, mode, scales, count, out));
    double sum = 0, peak = 0, power = 0;
    for (size_t i = 0; i < N; i++) {
        double d = (double)x[i] - out[i];
        peak = fmax(peak, fabs(d));
        sum += d * d;
        power += (double)x[i] * x[i];
    }
    assert(sqrt(sum / power) < 0.005);
    printf("mode=%u relative RMS=%.6f%%\n", mode, 100 * sqrt(sum / power));
    assert(e.max_abs == peak && e.rms == sqrt(sum / N));
    double max_weight = 0;
    for (size_t i = mode ? N - 1 : 0; i < N; i++)
        max_weight = fmax(max_weight, fabs(x[i]));
    assert(scales[count - 1] == max_weight / 127);
    hash_bytes(q, sizeof q);
    hash_bytes(out, sizeof out);
    scales[0] = INFINITY;
    assert(!zml_dequant_i8(q, N, mode, scales, count, out));
    assert(zeroed(out, sizeof out));
    x[N - 1] = NAN;
    assert(!zml_quant_i8(x, N, mode, q, scales, count, &e));
    assert(zeroed(q, sizeof q) && zeroed(scales, count * sizeof *scales));
    assert(e.max_abs == 0 && e.rms == 0);
}

static void extremes(void)
{
    float x[65] = {0}, out[65];
    x[32] = -FLT_MAX;
    x[64] = FLT_TRUE_MIN;
    int8_t q[65];
    double scales[3];
    zml_error error;
    assert(zml_quant_i8(x, 65, ZML_BLOCK, q, scales, 3, &error));
    assert(scales[0] == 0 && q[32] == -127 && q[64] == 127);
    assert(zml_dequant_i8(q, 65, ZML_BLOCK, scales, 3, out));
    assert(!memcmp(x, out, sizeof x));
    q[64] = INT8_MIN;
    assert(!zml_dequant_i8(q, 65, ZML_BLOCK, scales, 3, out));
    assert(zeroed(out, sizeof out));
    double logits[] = {-DBL_MAX, DBL_MAX}, p[2];
    assert(zml_softmax(logits, 2, p) && p[0] == 0 && p[1] == 1);
    float large[] = {1, 2, FLT_MAX, FLT_MAX};
    assert(!zml_rope_apply(large, 4, 78, out) && zeroed(out, 4 * sizeof *out));
}

static void reject(const uint8_t *bytes, size_t n)
{
    zml_model m;
    memset(&m, 1, sizeof m);
    assert(!zml_model_header_parse(bytes, n, &m));
    assert(zeroed(&m, sizeof m));
}

static void manifest_tests(void)
{
    zml_model m = {2, {{"weight", ZML_F16, 2, {2, 3}, 0, 12}, {"bias", ZML_F32, 1, {3}, 12, 12}}},
              parsed;
    uint8_t bytes[184], copy[184];
    memset(bytes, 0xa5, sizeof bytes);
    assert(zml_model_header_encode(&m, bytes, sizeof bytes));
    assert(bytes[12] == 160 && bytes[160] == 0xa5);
    assert(zml_model_header_parse(bytes, sizeof bytes, &parsed));
    assert(parsed.count == 2 && parsed.tensors[1].byte_offset == 12);
    memset(copy, 0xa5, sizeof copy);
    assert(zml_model_header_encode(&parsed, copy, sizeof copy));
    assert(!memcmp(bytes, copy, sizeof copy));
    hash_bytes(bytes, sizeof bytes);
    for (size_t n = 0; n < sizeof bytes; n++)
        reject(bytes, n);
    const size_t offsets[] = {0,       4,       8,       12,      16 + 31, 16 + 32,
                              16 + 36, 16 + 52, 16 + 63, 16 + 64, 88 + 56};
    for (size_t i = 0; i < sizeof offsets / sizeof *offsets; i++) {
        memcpy(copy, bytes, sizeof copy);
        copy[offsets[i]] = 255;
        reject(copy, sizeof copy);
    }
    memcpy(copy, bytes, sizeof copy);
    copy[88 + 56] = 11;
    reject(copy, sizeof copy);
    memcpy(copy, bytes, sizeof copy);
    copy[16 + 40] = 0;
    reject(copy, sizeof copy);
    memset(copy + 16 + 40, 255, 8);
    reject(copy, sizeof copy);
    m.tensors[0].shape[0] = 0;
    assert(!zml_model_header_encode(&m, copy, sizeof copy));
    assert(zeroed(copy, sizeof copy));
}

static double norm(const float *x, size_t n)
{
    double sum = 0;
    for (size_t i = 0; i < n; i++)
        sum += (double)x[i] * x[i];
    return sqrt(sum);
}

static void layers(void)
{
    double logits[] = {1000, 1001, 999}, p[3];
    assert(zml_softmax(logits, 3, p));
    assert(fabs(p[0] + p[1] + p[2] - 1) < 1e-12);
    assert(fabs(p[1] - 0.6652409557748218) < 1e-12);
    hash_bytes(p, sizeof p);
    logits[1] = NAN;
    assert(!zml_softmax(logits, 3, p) && zeroed(p, sizeof p));
    float x[] = {1, 2, 3, 4}, y[4];
    assert(zml_rmsnorm(x, 4, 0, y));
    assert(fabs(norm(y, 4) / 2 - 1) < 1e-6);
    assert(zml_layernorm(x, 4, 0, y));
    assert(fabs(y[0] + 1.3416407865) < 1e-6 && y[0] == -y[3]);
    assert(zml_rope_apply(x, 4, 17, y));
    assert(fabs(norm(x, 4) - norm(y, 4)) < 1e-6);
    assert(fabs(y[2] - (3 * cos(0.17) - 4 * sin(0.17))) < 1e-6);
    hash_bytes(y, sizeof y);
    assert(zml_gelu(1, y) && fabs(y[0] - 0.84119199) < 1e-6);
    assert(zml_silu(-1, y) && fabs(y[0] + 0.26894142) < 1e-6);
    assert(!zml_silu(INFINITY, y) && !y[0]);
    assert(!zml_gelu(NAN, y) && !y[0]);
    assert(!zml_rmsnorm(x, 0, 0, y));
    x[3] = INFINITY;
    assert(!zml_layernorm(x, 4, 0, y) && zeroed(y, sizeof y));
}

static void attention(void)
{
    float q[] = {1, 2, 3, 4, 2, 1, 1, 3}, k[] = {2, 0, 1, 1, 0, 1, 1, 2},
          v[] = {1, 3, 4, 6, 2, 7, 5, 0};
    float keys[8], values[8], batch[8], row[2];
    double work[4];
    zml_kv cache = {keys, values, 4, 2, 0};
    assert(!zml_kv_attend(&cache, q, work, row));
    assert(zml_attention_sdpa(q, k, v, 4, 2, work, batch));
    for (size_t t = 0; t < 4; t++) {
        size_t i = t * 2;
        assert(zml_kv_append(&cache, k + i, v + i));
        assert(zml_kv_attend(&cache, q + i, work, row));
        double sum = 0, ref = 0;
        for (size_t j = 0; j <= i; j += 2) {
            double w = exp((q[i] * k[j] + q[i + 1] * k[j + 1]) / sqrt(2));
            sum += w;
            ref += w * v[j];
        }
        assert(fabs(row[0] - ref / sum) < 1e-6);
        assert(fabs(row[0] - batch[i]) < 1e-6 && fabs(row[1] - batch[i + 1]) < 1e-6);
    }
    hash_bytes(batch, sizeof batch);
    assert(!zml_kv_append(&cache, k, v) && cache.used == 4);
    assert(!memcmp(keys, k, sizeof keys) && !memcmp(values, v, sizeof values));
    cache.capacity = SIZE_MAX;
    assert(!zml_kv_append(&cache, k, v));
    assert(!zml_kv_attend(&cache, q, work, row) && zeroed(row, sizeof row));
    k[7] = INFINITY;
    assert(!zml_attention_sdpa(q, k, v, 4, 2, work, batch) && zeroed(batch, sizeof batch));
}

int main(void)
{
    half_tests();
    extremes();
    quant_tests(ZML_TENSOR);
    quant_tests(ZML_BLOCK);
    manifest_tests();
    layers();
    attention();
    printf("zml FNV-1a-64 %016" PRIx64 "\n", digest);
    return 0;
}
