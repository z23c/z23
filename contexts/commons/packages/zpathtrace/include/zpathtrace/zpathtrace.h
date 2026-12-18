/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#ifndef ZPATHTRACE_H
#define ZPATHTRACE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* Buffer contracts (see README for the rendering model):
   Render into separate zero-initialized full-frame RGB sums and counts.
   Failure clears the addressed tile when its bounds are valid.
   Resolve uses linear exposure and clears up to min(out_bytes, frame bytes)
   on failure. Comparison uses all four byte channels with peak 255 and
   returns 200 dB for identical images. Supplied metrics are zero on failure. */

struct zpt_vec3 { float x, y, z; };
struct zpt_material {
    float albedo[3], emission[3];
    float roughness, metallic;
};
struct zpt_tri {
    struct zpt_vec3 v0, v1, v2;
    uint32_t material_id;
};
struct zpt_sphere {
    struct zpt_vec3 center;
    float radius;
    uint32_t material_id;
};
struct zpt_camera {
    struct zpt_vec3 origin, look_at, up;
    float fov_y_deg;
};
struct zpt_scene {
    const struct zpt_tri *tris;
    size_t tri_count;
    const struct zpt_sphere *spheres;
    size_t sphere_count;
    const struct zpt_material *materials;
    size_t material_count;
    float sky_color[3];
    uint32_t max_bounces;
};

bool zpt_scene_validate(const struct zpt_scene *scene);

bool zpt_render_tile(const struct zpt_scene *scene, const struct zpt_camera *cam,
                     uint32_t width, uint32_t height, uint32_t tile_x, uint32_t tile_y,
                     uint32_t tile_w, uint32_t tile_h, uint32_t samples_per_pixel,
                     uint64_t seed, float *accum_rgb, uint32_t *sample_counts);

bool zpt_resolve_rgba8(const float *accum_rgb, const uint32_t *sample_counts,
                       uint32_t width, uint32_t height, float exposure,
                       uint8_t *out_rgba, size_t out_bytes);

bool zpt_compare_images(const uint8_t *ref_rgba, const uint8_t *got_rgba,
                        uint32_t width, uint32_t height, double *out_mse,
                        double *out_psnr_db, uint8_t *out_max_channel_diff);

/* Optical depth is integrated extinction. Invalid scalar inputs return zero. */
double zpt_transmittance(double optical_depth);
double zpt_phase_hg(double cosine, double g);

/* Evaluate a scalar field at distance s along a caller-defined ray. */
typedef double (*zpt_field)(double s, void *context);
struct zpt_fog {
    double extinction, falloff, albedo, g;
};
struct zpt_volume { double transmittance, radiance; };
/* Extinction at s is extinction * exp(-falloff * (height + slope*s)).
   Light returns shadowed incident radiance. Null means no illumination. */
bool zpt_march(const struct zpt_fog *fog, double height, double slope,
               double distance, double cosine, uint32_t steps,
               zpt_field light, void *context, struct zpt_volume *out);

#define ZPT_MAX_TRACK_EVENTS 4096u
#define ZPT_MAX_TRACK_DEPTH 1e5
enum zpt_tracking { ZPT_RATIO, ZPT_DELTA };
struct zpt_track_result { double transmittance, distance; };
/* Delta returns zero at a real collision, one on escape. Ratio estimates
   transmittance over the full segment. Extinction must be <= majorant.
   Fails, leaving out untouched, if majorant * distance exceeds
   ZPT_MAX_TRACK_DEPTH or is not finite, or if the segment is not resolved
   within ZPT_MAX_TRACK_EVENTS samples. */
bool zpt_track(enum zpt_tracking mode, double distance, double majorant,
               zpt_field extinction, void *context, uint64_t *state,
               struct zpt_track_result *out);

struct zpt_env {
    uint32_t width, height;
    const double *rows, *columns;
};
struct zpt_env_sample {
    uint32_t x, y;
    struct zpt_vec3 direction;
    double pdf;
};
/* Lat-long packed linear RGB. Keep height*(width+1) doubles alive and
   immutable until done sampling. Both input variates are in [0,1). */
bool zpt_env_build_cdf(struct zpt_env *env, const float *rgb, uint32_t width,
                       uint32_t height, double *storage, size_t doubles);
bool zpt_env_sample(const struct zpt_env *env, double u, double v,
                    struct zpt_env_sample *out);

struct zpt_lens { float aperture_radius, focus_distance; };
struct zpt_ray { struct zpt_vec3 origin, direction; double t; };
/* Film coordinates in [-1,1], positive up. Disk variates and time in [0,1].
   Evaluate camera and scene at t before generating and tracing the ray. */
bool zpt_lens_ray(const struct zpt_camera *camera, const struct zpt_lens *lens,
                  float aspect, double x, double y, double u, double v,
                  double t, struct zpt_ray *out);
bool zpt_trace_ray(const struct zpt_scene *scene, const struct zpt_ray *ray,
                   uint64_t seed, double rgb[3]);

struct zpt_golden_limits { double rmse, log_rmse, p99, max_delta; };
struct zpt_golden_report {
    double rmse, log_rmse, p99, max_delta;
    bool passed;
};
/* Packed nonnegative linear RGB, one scratch double per pixel.
   Success means valid measurements. All four inclusive limits must pass. */
bool zpt_golden_diff(const float *ref, const float *live, size_t pixels,
                     double *scratch, const struct zpt_golden_limits *limits,
                     struct zpt_golden_report *out);
#endif
