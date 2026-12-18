/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#ifndef ZML_H
#define ZML_H
#include <stddef.h>
#include <stdint.h>

/* Caller supplies disjoint, correctly sized arrays. Counts are elements.
 * Checked operations return false and clear writable outputs on failure.
 * Impossible extents are never accessed. Cache append is transactional. */
uint16_t zml_f32_to_f16(float x);
float zml_f16_to_f32(uint16_t h);

enum { ZML_TENSOR = 0, ZML_BLOCK = 32 };
typedef struct {
    double max_abs, rms;
} zml_error;
/* One scale for mode 0, ceil(n/32) for mode 32. */
bool zml_quant_i8(const float *x, size_t n, unsigned mode, int8_t *q, double *scales,
                  size_t scale_count, zml_error *error);
bool zml_dequant_i8(const int8_t *q, size_t n, unsigned mode, const double *scales,
                    size_t scale_count, float *out);

enum {
    ZML_F32 = 1,
    ZML_F16 = 2,
    ZML_I8 = 3,
    ZML_MAX_TENSORS = 64,
    ZML_PREFIX = 16,
    ZML_RECORD = 72
};
typedef struct {
    char name[32];
    uint32_t dtype, ndims, shape[4];
    uint64_t byte_offset, byte_len;
} zml_tensor;
typedef struct {
    uint32_t count;
    zml_tensor tensors[ZML_MAX_TENSORS];
} zml_model;
/* Whole model span, payload follows prefix + count records. Encode writes
 * only the header on success. On failure it clears the supplied span.
 * Offsets are relative to payload. */
bool zml_model_header_encode(const zml_model *model, uint8_t *bytes, size_t size);
bool zml_model_header_parse(const uint8_t *bytes, size_t size, zml_model *model);

bool zml_silu(float x, float *out);
bool zml_gelu(float x, float *out);
bool zml_rmsnorm(const float *x, size_t n, float epsilon, float *out);
bool zml_layernorm(const float *x, size_t n, float epsilon, float *out);
bool zml_softmax(const double *x, size_t n, double *out);
bool zml_rope_apply(const float *x, size_t n, uint32_t position, float *out);

/* Single head, row-major [steps,width]. Scratch holds steps doubles. */
bool zml_attention_sdpa(const float *q, const float *k, const float *v, size_t steps, size_t width,
                        double *scratch, float *out);
typedef struct {
    float *keys, *values;
    size_t capacity, width, used;
} zml_kv;
bool zml_kv_append(zml_kv *cache, const float *key, const float *value);
/* One width-element query and output. Scratch holds used doubles. */
bool zml_kv_attend(const zml_kv *cache, const float *query, double *scratch, float *out);
#endif
