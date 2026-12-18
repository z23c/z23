/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0
 *
 * zbake - partition a lighting bake into content-addressed work units, admit
 * worker results fail-closed, merge them in canonical order, and invalidate
 * conservatively after a scene change. Pure C23, caller-owned storage, no heap.
 *
 * Admission checks that a result matches a planned contract. It does not prove
 * that the worker computed correct radiance, and it authenticates no worker:
 * do that in the transport that delivers results.
 */
#ifndef ZBAKE_H
#define ZBAKE_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

enum {
    ZBK_HASH_LEN = 32,
    ZBK_MAX_DIM = 16384,          /* atlas width and height */
    ZBK_MAX_PROBES = 1 << 24,
    ZBK_MAX_SAMPLES = 1 << 24,    /* samples per texel or probe */
    ZBK_MAX_UNITS = 1 << 16
};

enum zbk_status {
    ZBK_OK = 0,
    ZBK_ERR_ARG,        /* NULL, zero size or out-of-range parameter */
    ZBK_ERR_CAPACITY,   /* caller storage too small or job too large */
    ZBK_ERR_ALIAS,      /* caller buffers overlap */
    ZBK_ERR_MISMATCH,   /* world root, config hash or integrator version */
    ZBK_ERR_UNKNOWN,    /* unit_id is not in the plan */
    ZBK_ERR_RANGE,      /* sample range or element count differs from plan */
    ZBK_ERR_DUPLICATE,  /* unit already admitted */
    ZBK_ERR_VALUE       /* NaN, Inf, negative or inconsistent payload */
};

enum zbk_kind { ZBK_KIND_LIGHTMAP_TILE = 1, ZBK_KIND_PROBE_RANGE = 2 };

struct zbk_job {
    uint8_t world_root[ZBK_HASH_LEN];
    uint8_t light_cfg_hash[ZBK_HASH_LEN];
    uint32_t integrator_ver;
    uint32_t atlas_w, atlas_h;  /* both zero: no lightmap */
    uint32_t tile_size;
    uint32_t probe_count;       /* zero: no probes */
    uint32_t probes_per_unit;
    uint32_t total_samples;
    uint32_t spp_per_chunk;
};

struct zbk_unit {
    uint8_t unit_id[ZBK_HASH_LEN];
    uint32_t kind;            /* enum zbk_kind */
    uint32_t tile_x, tile_y;  /* probe units: first probe, probe count */
    uint32_t width, height;   /* probe units: probe count, 1 */
    uint32_t sample_start, sample_count;
    uint32_t elements;        /* width * height */
    size_t offset;            /* first element in the staging buffers */
};

struct zbk_result {
    uint8_t world_root[ZBK_HASH_LEN];
    uint8_t light_cfg_hash[ZBK_HASH_LEN];
    uint32_t integrator_ver;
    uint8_t unit_id[ZBK_HASH_LEN];
    uint32_t sample_start, sample_count;
    uint32_t elements;
    const float *rgb_sum;          /* 3 * elements linear radiance sums */
    const uint32_t *sample_counts; /* elements; each <= sample_count */
};

/* Caller-owned staging. rgb_cap and count_cap are array lengths. */
struct zbk_storage {
    float *rgb;        /* 3 per staged element */
    size_t rgb_cap;
    uint32_t *counts;  /* 1 per staged element */
    size_t count_cap;
    uint8_t *admitted; /* 1 per unit */
    size_t admitted_cap;
};

struct zbk_bake {
    struct zbk_job job;
    const struct zbk_unit *units; /* must stay unchanged while in use */
    size_t unit_count;
    struct zbk_storage store;
    size_t admitted_count;
};

/* Resolved targets: atlas_w * atlas_h texels, then probe_count probes. */
struct zbk_output {
    float *rgb;        /* 3 per target: mean linear radiance */
    size_t rgb_cap;
    uint32_t *counts;  /* 1 per target: samples merged */
    size_t count_cap;
};

struct zbk_aabb { float min[3], max[3]; };

enum zbk_source {
    ZBK_SRC_GEOMETRY = 1,
    ZBK_SRC_MATERIAL,
    ZBK_SRC_LIGHT,
    ZBK_SRC_PORTAL,
    ZBK_SRC_SUN_SKY  /* global: always invalidates the whole region */
};

/* Source (kind, id) influences the spatial box `region`. */
struct zbk_dep {
    uint32_t kind, id;
    struct zbk_aabb region;
};

struct zbk_change {
    uint32_t kind, id;
    uint32_t has_box;     /* 0 or 1: `box` is new space the change occupies */
    struct zbk_aabb box;
};

struct zbk_tracker {
    const struct zbk_dep *deps;
    size_t dep_count;
    const struct zbk_aabb *targets; /* spatial bounds of each tile or probe */
    size_t target_count;
    float bounce_expand_m;          /* must be finite and > 0 */
    uint32_t coverage_complete;     /* 1 only if deps lists every dependency */
};

enum zbk_full_reason {
    ZBK_FULL_NONE = 0,
    ZBK_FULL_GLOBAL,      /* sun or sky changed */
    ZBK_FULL_INCOMPLETE,  /* dependency coverage not claimed complete */
    ZBK_FULL_UNKNOWN_DEP  /* changed source has no dependency record */
};

struct zbk_inval {
    size_t dirty_count;
    uint32_t full_reason; /* enum zbk_full_reason */
};

/* Writes canonical-order units (lightmap tiles by row, then sample chunk;
 * then probe ranges). *count and *elements are set only on ZBK_OK. */
enum zbk_status zbk_plan(const struct zbk_job *job, struct zbk_unit *units,
                         size_t cap, size_t *count, size_t *elements);

/* Binds a plan to staging storage and clears the admitted flags. `units` must
 * be exactly what zbk_plan produces for `job`. */
enum zbk_status zbk_bake_init(struct zbk_bake *bake, const struct zbk_job *job,
                              const struct zbk_unit *units, size_t unit_count,
                              const struct zbk_storage *store);

/* Stores one worker result. Any status but ZBK_OK changes nothing. */
enum zbk_status zbk_admit(struct zbk_bake *bake, const struct zbk_result *r);

/* Merges admitted units in unit-index order, so arrival order cannot change
 * the bits. Missing units contribute zero samples. */
enum zbk_status zbk_resolve(const struct zbk_bake *bake,
                            const struct zbk_output *out);

/* SHA3-256 over the job, admitted flags and resolved output. */
enum zbk_status zbk_digest(const struct zbk_bake *bake,
                           const struct zbk_output *out,
                           uint8_t digest[ZBK_HASH_LEN]);

/* Sets dirty[i] to 1 for each target to rebake, else 0. `dirty` has
 * target_count bytes. Any status but ZBK_OK changes nothing. */
enum zbk_status zbk_invalidate(const struct zbk_tracker *tracker,
                               const struct zbk_change *changes, size_t n,
                               uint8_t *dirty, struct zbk_inval *info);

/* Level-major RGBA8, layers contiguous within a level. One-based layer IDs.
 * Power-of-two widths 16..512, up to 192 plates, six levels at most. */
struct zbk_atlas {
    uint8_t *data;
    size_t bytes;
    uint32_t size, layers;
};
struct zbk_contact {
    double pencil, halo, mx, mz;
};
struct zbk_area {
    double x, y, z, rx, rz, cosine, sine;
    uint32_t layer;
};
size_t zbk_atlas_bytes(uint32_t size, uint32_t layers);
enum zbk_status zbk_pack(struct zbk_atlas atlas, uint32_t layer,
                         const uint8_t *rgba, size_t bytes);
/* Span = local min X/Z, width, depth, ground Y. Row-major 3x4 yaw,
 * positive axis scales and translation. */
enum zbk_status zbk_place(uint32_t layer, const double span[5],
                          const double transform[12], struct zbk_area *out);
/* World X/Z outside the area gives neutral contact. */
enum zbk_status zbk_sample(struct zbk_atlas atlas, struct zbk_area area,
                           double x, double z, uint32_t level, struct zbk_contact *out);
/* Unit sun direction projected onto world X/Z, moments in model space. */
double zbk_visibility(struct zbk_contact contact, struct zbk_area area,
                      double sun_x, double sun_z);
/* Per linear colour channel. Shadow is moving-vehicle opacity, 0 = clear. */
double zbk_compose(double visibility, double ambient, double bounce,
                   double dynamic, double shadow);

#ifdef __cplusplus
}
#endif
#endif /* ZBAKE_H */
