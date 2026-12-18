/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * zruntime - unified fixed-step frame runtime.
 *
 * Four parts, all in caller-owned storage with no heap allocation:
 *   pacer     integer-exact fixed-step accumulator with a spiral guard
 *   pipeline  ordered multi-phase system execution, fail-closed
 *   tx        frame-boundary command buffer, all-or-nothing commit
 *   profile   rolling per-phase microsecond timings and percentiles
 *
 * Digests here are FNV-1a-64 determinism fingerprints.  They detect
 * divergence between runs; they are not cryptographic and prove nothing
 * about who produced the data.
 *
 * Nothing here is thread safe: one thread owns a runtime and its parts.
 */
#ifndef ZRUNTIME_H
#define ZRUNTIME_H

#include <stdbool.h>
#include <stdint.h>

#define ZRT_MAX_SYSTEMS 32
#define ZRT_PROFILE_WINDOW 256
#define ZRT_MAX_TICK_HZ 1000
#define ZRT_MAX_SUBSTEPS 64
#define ZRT_MAX_DT_LIMIT_S 1000.0

typedef enum {
    ZRT_OK = 0,
    ZRT_ERR_ARG,     /* null pointer, bad id, bad configuration */
    ZRT_ERR_DT,      /* frame delta is NaN, infinite or not positive */
    ZRT_ERR_FULL,    /* fixed capacity exhausted */
    ZRT_ERR_SYSTEM,  /* a system reported failure */
    ZRT_ERR_HALTED,  /* pipeline is latched after a failure */
    ZRT_ERR_BUSY,    /* pipeline changed or run while running */
    ZRT_ERR_EXISTS,  /* spawn of a live entity id */
    ZRT_ERR_MISSING, /* command names an entity that is not live */
    ZRT_ERR_VALUE    /* bad command type, asset or transform */
} zrt_status;

typedef enum {
    ZRT_PHASE_INPUT = 0,
    ZRT_PHASE_FIXED_PHYSICS, /* runs once per fixed substep */
    ZRT_PHASE_AI_NAV,
    ZRT_PHASE_ANIMATION,
    ZRT_PHASE_WORLD_STREAM,
    ZRT_PHASE_RENDER_PREP,
    ZRT_PHASE_POST_FRAME,
    ZRT_PHASE_COUNT
} zrt_phase;

/* Profile series: one per phase, then the whole frame. */
#define ZRT_SERIES_FRAME ((uint32_t)ZRT_PHASE_COUNT)

const char *zrt_status_name(zrt_status status);

/* ---- fixed-step pacer ------------------------------------------------ */

typedef struct {
    uint32_t tick_hz;      /* 1..ZRT_MAX_TICK_HZ, e.g. 60, 120, 240 */
    uint32_t max_substeps; /* 1..ZRT_MAX_SUBSTEPS */
    double max_dt_s;       /* longer frame deltas are clamped to this */
} zrt_pacer_config;

typedef struct {
    zrt_pacer_config cfg;
    uint64_t accumulator; /* nanoseconds * tick_hz; one tick is 1e9 */
    uint64_t tick_id;     /* fixed ticks issued so far */
    uint64_t frame_id;    /* frames accepted so far */
    bool ready;
} zrt_pacer;

typedef struct {
    uint32_t substeps;
    double alpha;           /* interpolation factor in [0, 1) */
    double fixed_dt_s;
    uint64_t first_tick_id; /* id of substep 0 */
    uint64_t frame_id;
    uint64_t dropped_ticks; /* whole ticks discarded by the spiral guard */
    bool dt_clamped;
} zrt_step;

zrt_status zrt_pacer_init(zrt_pacer *pacer, const zrt_pacer_config *cfg);
/* A rejected delta leaves the pacer unchanged. */
zrt_status zrt_pacer_advance(zrt_pacer *pacer, double dt_s, zrt_step *out);

/* ---- phase pipeline -------------------------------------------------- */

typedef struct {
    zrt_phase phase;
    uint32_t substep;  /* 0 outside FIXED_PHYSICS */
    uint32_t substeps; /* fixed substeps this frame */
    uint64_t tick_id;  /* this substep, or the first one of the frame */
    uint64_t frame_id;
    double fixed_dt_s;
    double alpha;
} zrt_tick;

/* Returns 0 on success; anything else halts the pipeline. */
typedef int (*zrt_system_fn)(void *user, const zrt_tick *tick);

/* Monotonic microsecond clock supplied by the host. */
typedef uint64_t (*zrt_clock_fn)(void *user);

typedef struct {
    zrt_system_fn fn;
    void *user;
    uint32_t id; /* nonzero, unique; identifies the system in the trace */
    zrt_phase phase;
} zrt_system;

typedef struct {
    zrt_system systems[ZRT_MAX_SYSTEMS];
    uint32_t count;
    uint32_t phase_mask; /* bit n enables phase n */
    bool halted;
    bool running;
} zrt_pipeline;

typedef struct {
    uint64_t trace; /* fingerprint of every call made and its result */
    uint32_t calls;
    zrt_phase failed_phase; /* valid only for ZRT_ERR_SYSTEM */
    uint32_t failed_id;
    int failed_rc;
    uint32_t phase_us[ZRT_PHASE_COUNT]; /* zero without a clock */
} zrt_run;

zrt_status zrt_pipeline_init(zrt_pipeline *pipeline);
/* Systems of one phase run in registration order. */
zrt_status zrt_pipeline_add(zrt_pipeline *pipeline, zrt_phase phase,
                            uint32_t id, zrt_system_fn fn, void *user);
zrt_status zrt_pipeline_set_phase(zrt_pipeline *pipeline, zrt_phase phase,
                                  bool enabled);
/* The first failing system stops the frame and latches the pipeline. */
zrt_status zrt_pipeline_run(zrt_pipeline *pipeline, const zrt_step *step,
                            zrt_clock_fn clock, void *clock_user,
                            zrt_run *out);
void zrt_pipeline_clear_halt(zrt_pipeline *pipeline);

/* ---- transactional command buffer ------------------------------------ */

typedef struct {
    float position[3];
    float rotation[4]; /* quaternion x, y, z, w; must not be zero */
    float scale[3];    /* every component nonzero */
} zrt_transform;

typedef struct {
    uint32_t entity_id; /* 0 marks a free slot */
    uint32_t reserved;
    uint64_t asset_id;
    zrt_transform xf;
} zrt_entity;

typedef struct {
    zrt_entity *entities; /* caller storage, `capacity` slots */
    uint32_t capacity;
    uint32_t live_count;
    uint64_t revision;    /* bumps once per committed non-empty batch */
} zrt_world;

typedef enum {
    ZRT_CMD_SPAWN = 1,     /* uses entity_id, asset_id, xf */
    ZRT_CMD_DESPAWN,       /* uses entity_id */
    ZRT_CMD_SET_TRANSFORM, /* uses entity_id, xf */
    ZRT_CMD_SWAP_ASSET     /* uses entity_id, asset_id */
} zrt_cmd_type;

typedef struct {
    zrt_cmd_type type;
    uint32_t entity_id;
    uint64_t asset_id;
    zrt_transform xf;
} zrt_command;

typedef struct {
    zrt_command *items; /* caller storage, `capacity` commands */
    uint32_t capacity;
    uint32_t count;
    bool overflowed; /* a command was lost; the batch cannot commit */
} zrt_tx;

zrt_status zrt_world_init(zrt_world *world, zrt_entity *storage,
                          uint32_t capacity);
const zrt_entity *zrt_world_find(const zrt_world *world, uint32_t entity_id);
uint64_t zrt_world_digest(const zrt_world *world);

zrt_status zrt_tx_init(zrt_tx *tx, zrt_command *storage, uint32_t capacity);
zrt_status zrt_tx_push(zrt_tx *tx, const zrt_command *command);
void zrt_tx_discard(zrt_tx *tx);
/* Apply every staged command in order, or none.  `scratch` holds
 * world->capacity slots and must not overlap the live storage.  The queue
 * is emptied on success and on rejection.  On rejection the world is not
 * written and *failed_index names the bad command (count if the batch
 * overflowed). */
zrt_status zrt_tx_commit(zrt_tx *tx, zrt_world *world, zrt_entity *scratch,
                         uint32_t *failed_index);

/* ---- frame profile --------------------------------------------------- */

typedef struct {
    uint32_t samples[ZRT_PHASE_COUNT + 1][ZRT_PROFILE_WINDOW];
    uint32_t head;
    uint32_t count;
    uint32_t budget_us; /* 16667 for 60 FPS, 8333 for 120 FPS */
    uint64_t frames;
    uint64_t overruns; /* lifetime frames strictly over budget */
} zrt_profile;

typedef struct {
    uint32_t count;
    uint32_t p50_us, p95_us, p99_us, max_us; /* nearest rank */
    uint32_t over_budget; /* window samples strictly over budget */
} zrt_stats;

zrt_status zrt_profile_init(zrt_profile *profile, uint32_t budget_us);
zrt_status zrt_profile_record(zrt_profile *profile,
                              const uint32_t phase_us[ZRT_PHASE_COUNT],
                              uint32_t frame_us);
zrt_status zrt_profile_stats(const zrt_profile *profile, uint32_t series,
                             zrt_stats *out);
/* Fingerprint of budget, lifetime counters and the window, oldest first. */
uint64_t zrt_digest(const zrt_profile *profile);

/* ---- whole frame ----------------------------------------------------- */

typedef struct {
    zrt_pacer *pacer;       /* required */
    zrt_pipeline *pipeline; /* required */
    zrt_tx *tx;             /* optional; needs world and scratch */
    zrt_world *world;
    zrt_entity *scratch;    /* world->capacity slots */
    zrt_profile *profile;   /* optional; filled only when clock is set */
    zrt_clock_fn clock;     /* optional */
    void *clock_user;
} zrt_runtime;

typedef struct {
    zrt_step step;
    zrt_run run;
    zrt_status tx_status;
    uint32_t tx_failed_index;
} zrt_frame;

/* Pace, run the phases, then commit staged commands at the frame boundary.
 * A failed system discards the batch.  A rejected batch is reported as the
 * return value and in tx_status.  Time consumed by the pacer is not given
 * back. */
zrt_status zrt_runtime_frame(zrt_runtime *runtime, double dt_s,
                             zrt_frame *out);

#endif /* ZRUNTIME_H */
