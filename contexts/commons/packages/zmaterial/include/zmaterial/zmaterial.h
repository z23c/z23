/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#ifndef ZMATERIAL_H
#define ZMATERIAL_H

#include <stdbool.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Linear-space metallic-roughness material. reflectance 0.5 gives F0 0.04. */
typedef struct zmat_pbr {
    float base_color[4];
    float metallic;
    float roughness;
    float reflectance;
    float emissive[3];
    float normal_scale;
    float ao_strength;
} zmat_pbr;

typedef enum zmat_preset {
    ZMAT_PRESET_STEEL = 0,
    ZMAT_PRESET_GOLD = 1,
    ZMAT_PRESET_WOOD = 2,
    ZMAT_PRESET_CONCRETE = 3,
    ZMAT_PRESET_GLASS = 4,
    ZMAT_PRESET_RUBBER = 5,
    ZMAT_PRESET_GRASS = 6,
    ZMAT_PRESET_WATER = 7,
    ZMAT_PRESET_COUNT = 8
} zmat_preset;

/* Colors and scalar fractions are in [0,1]; normal_scale is finite and >= 0. */
bool zmat_pbr_validate(const zmat_pbr *material);

/* Copy one calibrated preset. On failure, zero *out and return false. */
bool zmat_pbr_preset(zmat_preset preset, zmat_pbr *out);

/* Evaluate one punctual light with GGX, Schlick Fresnel and Smith visibility.
 * normal, light_dir and view_dir point toward the surface, light and viewer,
 * respectively, and must be unit vectors. Colors and results are linear RGB.
 * Emissive is added; alpha, normal_scale and ao_strength are not applied here.
 * On failure, zero out_rgb and return false. Backfaces receive only emissive. */
bool zmat_eval_pbr_direct(const zmat_pbr *material, const float normal[3],
                          const float light_dir[3], const float view_dir[3],
                          const float light_color[3], float light_intensity,
                          float out_rgb[3]);

/* All textures are tightly packed, row-major RGBA8. Dimensions and cell or
 * feature sizes must be nonzero. Calls fail before writing on bad arguments.
 * The same arguments and seed produce the same bytes on every platform. */
bool zmat_tex_checker(uint32_t width, uint32_t height, uint32_t cell_size,
                      uint32_t seed, const uint8_t color_a[4],
                      const uint8_t color_b[4], uint8_t *rgba);

/* Cubically smoothed seeded value noise; grayscale RGB and alpha 255. */
bool zmat_tex_value_noise(uint32_t width, uint32_t height, uint32_t cell_size,
                          uint32_t seed, uint8_t *rgba);

/* Running-bond bricks with per-brick seeded shade variation. */
bool zmat_tex_brick(uint32_t width, uint32_t height, uint32_t brick_width,
                    uint32_t brick_height, uint32_t mortar_width, uint32_t seed,
                    const uint8_t brick_color[4],
                    const uint8_t mortar_color[4], uint8_t *rgba);

/* Seeded warped growth rings in a fixed wood palette; alpha 255. */
bool zmat_tex_wood_grain(uint32_t width, uint32_t height, uint32_t ring_count,
                         uint32_t seed, uint8_t *rgba);

/* Sobel-filter one-byte heights into tangent-space RGBA8 normals. Edges use
 * clamped samples; image rows point down +Y. strength is finite and >= 0.
 * height_map and rgba must address distinct, caller-owned buffers. */
bool zmat_height_to_normal(const uint8_t *height_map, uint32_t width,
                           uint32_t height, float strength, uint8_t *rgba);

/* Outward unit directions in the local tangent, bitangent, normal frame.
 * Evaluators return linear RGB without lighting, emission or cosine unless
 * noted. Use distinct output storage. Invalid inputs return false. */
typedef struct {
    zmat_pbr base;
    double clearcoat, clearcoat_roughness; /* [0,1], [0.02,1] when active */
    double anisotropy; /* [-1,1], positive broadens along tangent */
} zmat_surface;

bool zmat_bsdf_eval(const zmat_surface *s, const double v[3], const double l[3],
                    double rgb[3]);

typedef struct {
    double subsurface_weight, scatter_color[3], scatter_radius_m;
    double transmission_weight, thickness_m;
} zmat_organic;

/* Diffuse response including incident cosine. Both weights and colors
 * are in [0,1]. Distances are nonnegative, radius positive. */
bool zmat_organic_eval(const zmat_organic *s, const double albedo[3],
                       double n_dot_l, double rgb[3]);

typedef struct {
    double melanin, roughness, cuticle_shift_rad; /* [0,1], [0,1], [-0.3,0.3] */
} zmat_hair;

/* The local x axis follows the fiber from root to tip. */
bool zmat_hair_eval(const zmat_hair *s, const double v[3], const double l[3],
                    double rgb[3]);

typedef enum { ZMAT_REC709, ZMAT_DISPLAY_P3, ZMAT_REC2020 } zmat_gamut;
/* Linear D65 RGB. In-place allowed. Out-of-gamut values are preserved. */
bool zmat_convert_rgb(zmat_gamut from, zmat_gamut to, const double in[3], double out[3]);

/* Normalized [0,1], with PQ linear 1 corresponding to 10000 cd/m^2. */
double zmat_srgb_encode(double x);
double zmat_srgb_decode(double x);
double zmat_pq_encode(double x);
double zmat_pq_decode(double x);

/* Scene-linear channels after exposure. Scalar curves approach unity.
 * Use the RGB variant for highlight desaturation in linear Rec.709. */
double zmat_tonemap_aces(double x);
double zmat_tonemap_agx(double x);
void zmat_tonemap_agx_rgb(const double in[3], double out[3]);

enum { ZMAT_BINS = 256 };
typedef struct { uint32_t bins[ZMAT_BINS]; } zmat_histogram;
typedef struct {
    double ev, min_ev, max_ev;
    double speed_up, speed_down; /* inverse seconds for rising/falling gain */
} zmat_exposure;

/* Zero histogram before each frame. Positive linear luminance is binned
 * over [-16,16] stops. Empty frames hold EV. Apply gain exp2(ev). */
bool zmat_histogram_add(zmat_histogram *h, double luminance);
bool zmat_exposure_adapt(zmat_exposure *e, const zmat_histogram *h, double seconds);

#ifdef __cplusplus
}
#endif

#endif
