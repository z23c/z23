/* Caller-owned mip chain. No heap. Apache-2.0. */
#ifndef ZMIPS_H
#define ZMIPS_H

#include <stddef.h>
#include <stdint.h>

enum zmips_err {
    ZMIPS_OK = 0,
    ZMIPS_ERR_NULL = 1,
    ZMIPS_ERR_RANGE = 2,
    ZMIPS_ERR_OVERFLOW = 3,
    ZMIPS_ERR_SMALL = 4,
    ZMIPS_ERR_ALIAS = 5,
    ZMIPS_ERR_FORMAT = 6
};

enum zmips_filter {
    ZMIPS_FILTER_BOX = 0,
    ZMIPS_FILTER_KAISER = 1,
    ZMIPS_FILTER_LANCZOS3 = 2
};

enum zmips_wrap {
    ZMIPS_WRAP_CLAMP = 0,
    ZMIPS_WRAP_REPEAT = 1
};

enum zmips_space {
    ZMIPS_SPACE_LINEAR = 0,
    ZMIPS_SPACE_SRGB = 1,
    ZMIPS_SPACE_NORMAL = 2,
    ZMIPS_SPACE_CUTOUT = 3
};

enum zmips_format {
    ZMIPS_RGBA8 = 0,
    ZMIPS_RGBA32F = 1
};

enum { ZMIPS_LEVEL_CAP = 16 };

/* Tight rows. RGBA8 is 4 bytes per texel. RGBA32F is 4 floats.
   Edges above 65535 are refused. Scratch must not overlap either image. */
struct zmips_image {
    uint32_t width;
    uint32_t height;
    int32_t format;
    void *texels;
};

/* coverage_target < 0 measures the source. Kaiser beta <= 0 selects 6.
   Cutout and any non-normal space with alpha_cutoff > 0 scales alpha. */
struct zmips_params {
    int32_t filter;
    int32_t wrap;
    int32_t space;
    float alpha_cutoff;
    float kaiser_beta;
    float coverage_target;
};

struct zmips_level {
    uint32_t width;
    uint32_t height;
    uint64_t offset;
    uint64_t nbytes;
};

struct zmips_layout {
    uint32_t count;
    uint64_t total;
    struct zmips_level level[ZMIPS_LEVEL_CAP];
};

const char *zmips_err_str(int err);

float zmips_srgb_to_linear(float encoded);
float zmips_linear_to_srgb(float linear);
float zmips_srgb8_to_linear(uint8_t encoded);
uint8_t zmips_linear_to_srgb8(float linear);

float zmips_u8_to_unit(uint8_t v);
uint8_t zmips_unit_to_u8(float v);
float zmips_u8_to_snorm(uint8_t v);
uint8_t zmips_snorm_to_u8(float v);

float zmips_toksvig_variance(float mean_length);
float zmips_toksvig_roughness(float roughness, float mean_length);
int zmips_renormalize(float *x, float *y, float *z);

float zmips_alpha_coverage(const float *alpha, size_t count, float cutoff);
float zmips_alpha_scale(const float *alpha, size_t count, float cutoff,
                        float target);

uint32_t zmips_next_dim(uint32_t n);
int zmips_image_bytes(uint32_t width, uint32_t height, int32_t format,
                      uint64_t *out);
int zmips_scratch_bytes(uint32_t src_w, uint32_t src_h,
                        uint32_t dst_w, uint32_t dst_h, size_t *out);
int zmips_layout(uint32_t width, uint32_t height, int32_t format,
                 struct zmips_layout *out);

int zmips_downsample(const struct zmips_image *src, struct zmips_image *dst,
                     const struct zmips_params *params,
                     void *scratch, size_t scratch_bytes);

int zmips_chain(const struct zmips_image *src, const struct zmips_params *params,
                void *dest, size_t dest_bytes,
                void *scratch, size_t scratch_bytes,
                struct zmips_layout *layout);

uint64_t zmips_digest(const void *data, size_t nbytes);

#endif
