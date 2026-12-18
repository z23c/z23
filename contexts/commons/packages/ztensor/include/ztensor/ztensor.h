/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * ztensor — deterministic CPU tensor math, local inference primitives,
 * and a BT.709 RGBA8 / YUV420p frame path.
 *
 * Every buffer is caller-owned. Functions return false without writing
 * outputs when an argument is missing, a size overflows, a value is
 * non-finite, or ranges alias. The frame ring is the one exception:
 * a full ring increments drop_count and leaves the stored frames as
 * they were.
 */
#ifndef ZTENSOR_H
#define ZTENSOR_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

struct ztensor_view {
    float *data;
    uint32_t shape[4];
    uint32_t rank;
};

struct ztensor_cview {
    const float *data;
    uint32_t shape[4];
    uint32_t rank;
};

/* Product of shape[0..rank). rank is 1..4. Zero dims and overflow fail. */
bool ztensor_numel(const uint32_t shape[4], uint32_t rank, size_t *out);

bool ztensor_view_bind(struct ztensor_view *v, float *data,
                       const uint32_t shape[4], uint32_t rank);
bool ztensor_cview_bind(struct ztensor_cview *v, const float *data,
                        const uint32_t shape[4], uint32_t rank);

/* C = alpha * A[m,k] * B[k,n] + beta * C, row-major, 32x32 tiles.
 * Inner sums use double. beta == 0 does not read C. A, B, and C must
 * not overlap. Non-finite inputs fail before C is stored. */
bool ztensor_gemm_f32(float *c, const float *a, const float *b,
                      uint32_t m, uint32_t n, uint32_t k,
                      float alpha, float beta);

/* Symmetric int8 row: scale = max(|x|) / 127, codes in [-127, 127].
 * An all-zero row stores scale 0 and codes 0. */
bool ztensor_quantize_i8_row(int8_t *out, float *scale,
                             const float *x, uint32_t n);

/* y[i] = w_scale[i] * x_scale * dot(w_row[i], x) with an int32 dot.
 * w is rows*cols row-major. cols above 131071 fails (int32 bound). */
bool ztensor_q8_matvec(float *y, const int8_t *w, const float *w_scale,
                       const int8_t *x, float x_scale,
                       uint32_t rows, uint32_t cols);

/* out[i] = weight[i] * x[i] / rms(x). Sum of squares is scaled by
 * max |x| and accumulated in double. eps must be finite and > 0. */
bool ztensor_rmsnorm(float *out, const float *x, const float *weight,
                     uint32_t n, float eps);

/* Max-shifted softmax in double. out may equal x. */
bool ztensor_softmax(float *out, const float *x, uint32_t n);

/* out[i] = gate[i] * sigmoid(gate[i]) * up[i], double then narrowed. */
bool ztensor_silu_mul(float *out, const float *gate, const float *up,
                      uint32_t n);

/* In-place rotary pairs (i, i+dim/2). dim even and >= 2.
 * theta_base > 1. Each pair is a plane rotation, so the L2 norm holds. */
bool ztensor_rope_apply(float *vec, uint32_t dim, uint32_t pos, float theta_base);

/* One causal head: q attends to every cached key 0..seq_len-1.
 * scores_scratch has seq_len floats. out has head_dim floats.
 * k_cache and v_cache are seq_len * head_dim, row-major. */
bool ztensor_causal_attention_head(float *out, const float *q,
                                   const float *k_cache, const float *v_cache,
                                   uint32_t seq_len, uint32_t head_dim,
                                   float *scores_scratch);

enum zmedia_format {
    ZMEDIA_FMT_RGBA8 = 1,
    ZMEDIA_FMT_YUV420P = 2
};

/* Full-range BT.709, integer Q16. width and height even and >= 2.
 * Y plane is width*height. U and V are (width/2)*(height/2).
 * RGBA is packed R,G,B,A. Alpha is ignored on the way to YUV and
 * written as 255 on the way back. Caps are byte capacities. */
bool zmedia_rgba_to_yuv420p(uint8_t *y, uint8_t *u, uint8_t *v,
                            size_t y_cap, size_t u_cap, size_t v_cap,
                            const uint8_t *rgba, size_t rgba_cap,
                            uint32_t width, uint32_t height);

bool zmedia_yuv420p_to_rgba(uint8_t *rgba, size_t rgba_cap,
                            const uint8_t *y, const uint8_t *u, const uint8_t *v,
                            size_t y_cap, size_t u_cap, size_t v_cap,
                            uint32_t width, uint32_t height);

struct zmedia_frame {
    int64_t pts_us;
    uint32_t width;
    uint32_t height;
    uint32_t format;
    uint8_t keyframe;
};

struct zmedia_frame_ring {
    struct zmedia_frame *slots;
    uint32_t cap;
    uint32_t head;
    uint32_t tail;
    uint32_t count;
    uint64_t drop_count;
    int64_t last_pts_us;
    uint8_t have_pts;
};

bool zmedia_ring_init(struct zmedia_frame_ring *ring,
                      struct zmedia_frame *slots, uint32_t cap);

/* Strictly increasing non-negative PTS. A full ring drops the new
 * frame, increments drop_count, and returns false. */
bool zmedia_ring_push(struct zmedia_frame_ring *ring,
                      const struct zmedia_frame *frame);

bool zmedia_ring_pop(struct zmedia_frame_ring *ring,
                     struct zmedia_frame *out);

uint32_t zmedia_ring_count(const struct zmedia_frame_ring *ring);
uint64_t zmedia_ring_drops(const struct zmedia_frame_ring *ring);

#ifdef __cplusplus
}
#endif

#endif /* ZTENSOR_H */
