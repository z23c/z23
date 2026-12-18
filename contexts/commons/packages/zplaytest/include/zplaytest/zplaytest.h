/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * zplaytest — deterministic input-tape playtesting and an integer
 * frame profiler. Caller-owned buffers only. No heap,
 * no clock. Value types below are the caller's storage.
 */
#ifndef ZPLAYTEST_H
#define ZPLAYTEST_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

enum {
    ZPLAYTEST_TAPE_MAGIC = 0x3154505Au, /* bytes 'Z','P','T','1' on the wire */
    ZPLAYTEST_TAPE_VERSION = 1u,
    ZPLAYTEST_FRAME_BYTES = 16u,
    ZPLAYTEST_TAPE_HEADER = 12u
};

enum zplaytest_assert_op {
    ZPLAYTEST_ASSERT_EQ = 1,
    ZPLAYTEST_ASSERT_GE = 2,
    ZPLAYTEST_ASSERT_LE = 3,
    ZPLAYTEST_ASSERT_RANGE = 4,
    ZPLAYTEST_ASSERT_CHANGED = 5
};

struct zplaytest_frame {
    uint32_t tick;
    uint32_t buttons_mask;
    int16_t axes[4];
};

struct zplaytest_tape {
    struct zplaytest_frame *frames;
    uint32_t cap;
    uint32_t count;
    uint32_t cursor;
};

struct zplaytest_input {
    uint32_t buttons_mask;
    int16_t axes[4];
};

struct zplaytest_keyframe {
    uint32_t start_tick;
    uint32_t end_tick;
    uint32_t buttons_mask;
    int16_t axes[4];
};

struct zplaytest_check {
    uint32_t tick;
    enum zplaytest_assert_op op;
    const char *metric;
    int64_t a;
    int64_t b;
};

struct zplaytest_scenario {
    const struct zplaytest_keyframe *keys;
    uint32_t key_count;
    const struct zplaytest_check *checks;
    uint32_t check_count;
};

struct zplaytest_report {
    bool passed;
    uint32_t fail_tick;
    char fail_metric[48];
    uint32_t checks_run;
    uint32_t checks_failed;
};

typedef void (*zplaytest_step_fn)(void *world, uint32_t tick,
                                  const struct zplaytest_input *in);
typedef bool (*zplaytest_metric_fn)(const void *world, const char *name,
                                    int64_t *out);

struct zprofile_sample {
    uint32_t frame_us;
    uint32_t sim_us;
    uint32_t render_us;
    uint32_t alloc_bytes;
    uint32_t entity_count;
};

struct zprofile_ring {
    struct zprofile_sample *samples;
    uint32_t cap;
    uint32_t count;
    uint32_t head;
};

struct zprofile_stats {
    uint32_t min_us;
    uint32_t mean_us;
    uint32_t p50_us;
    uint32_t p95_us;
    uint32_t p99_us;
    uint32_t max_us;
    uint32_t budget_exceeded;
    uint32_t n;
};

bool zplaytest_tape_init(struct zplaytest_tape *tape,
                         struct zplaytest_frame *frames, uint32_t cap);
bool zplaytest_tape_append(struct zplaytest_tape *tape,
                           const struct zplaytest_frame *frame);
void zplaytest_tape_rewind(struct zplaytest_tape *tape);
bool zplaytest_tape_next(struct zplaytest_tape *tape,
                         struct zplaytest_frame *out);

/* FNV-1a 64 over previous digest, tick, and state bytes. Returns 0
 * when state is NULL and len is not 0. */
uint64_t zplaytest_digest_step(uint64_t prev, uint32_t tick,
                               const void *state, size_t len);

size_t zplaytest_tape_wire_size(uint32_t count);
size_t zplaytest_tape_serialize(const struct zplaytest_tape *tape,
                                unsigned char *dst, size_t dst_cap);
bool zplaytest_tape_deserialize(struct zplaytest_tape *tape,
                                const unsigned char *src, size_t len);

bool zplaytest_scenario_run(const struct zplaytest_scenario *scenario,
                            void *world, zplaytest_step_fn step,
                            zplaytest_metric_fn metric, uint32_t tick_count,
                            struct zplaytest_report *report);
size_t zplaytest_report_json(const struct zplaytest_report *report,
                             char *buf, size_t cap);

bool zprofile_ring_init(struct zprofile_ring *ring,
                        struct zprofile_sample *samples, uint32_t cap);
bool zprofile_ring_push(struct zprofile_ring *ring,
                        const struct zprofile_sample *sample);
/* Integer nearest-rank percentiles of frame_us over the live window.
 * scratch holds n uint32_t values. Empty ring returns false. */
bool zprofile_ring_stats(const struct zprofile_ring *ring, uint32_t *scratch,
                         uint32_t scratch_n, uint32_t budget_us,
                         struct zprofile_stats *out);
/* Zero-based nearest-rank index. Rank is ceil(pct * n / 100) in uint64_t,
 * then clamped to [1, n]. n == 0 returns 0. */
uint32_t zprofile_rank_index(uint32_t n, uint32_t pct);

enum zpt_failure {
    ZPT_PASS = 0,
    ZPT_FAIL_INVALID = 1u << 0,
    ZPT_FAIL_NONFINITE = 1u << 1,
    ZPT_FAIL_PHYSICS_BLOWUP = 1u << 2,
    ZPT_FAIL_STUCK = 1u << 3,
    ZPT_FAIL_FALL = 1u << 4,
    ZPT_FAIL_TIMEOUT = 1u << 5,
    ZPT_FAIL_ZONE = 1u << 6,
    ZPT_FAIL_SCORE = 1u << 7,
    ZPT_FAIL_P50 = 1u << 8,
    ZPT_FAIL_P95 = 1u << 9,
    ZPT_FAIL_P99 = 1u << 10,
    ZPT_FAIL_MAX_FRAME = 1u << 11,
    ZPT_FAIL_HITCH_BUDGET = 1u << 12,
    ZPT_FAIL_RAM = 1u << 13,
    ZPT_FAIL_VRAM = 1u << 14,
    ZPT_FAIL_REGRESSION = 1u << 15,
    ZPT_FAIL_TRAJECTORY = 1u << 16,
    ZPT_FAIL_DIGEST = 1u << 17
};

struct zpt_vec { float x, y, z; };
struct zpt_sample {
    struct zpt_vec position, velocity;
    float mass_kg, gravity, frame_ms;
    int64_t score;
    uint64_t ram_bytes, vram_bytes;
};

enum zpt_op {
    ZPT_MOVE_TO, ZPT_WAIT, ZPT_PRESS_BUTTON, ZPT_VERIFY_IN_ZONE, ZPT_VERIFY_SCORE_GE
};

struct zpt_action {
    enum zpt_op op;
    uint32_t ticks; /* Move deadline or hold duration. Assertions take one tick. */
    struct zpt_vec target;
    float radius;
    uint32_t button;
    int64_t score;
};

struct zpt_limits {
    uint32_t max_ticks, stuck_ticks;
    float kill_plane_y;
    double max_energy, max_speed;
};

struct zpt_run {
    uint32_t ticks, completed, failures, fail_tick;
    double peak_energy, peak_speed;
    uint64_t digest;
};

/* One fixed step per call. Supply the complete post-step observation. */
typedef bool (*zpt_step_fn)(void *world, uint32_t tick, const struct zpt_action *action,
                            struct zpt_sample *out);

uint32_t zpt_run_scenario(const struct zpt_action *plan, uint32_t count,
                          struct zpt_vec initial, const struct zpt_limits *limits,
                          zpt_step_fn step, void *world, struct zpt_sample *trace,
                          uint32_t capacity, struct zpt_run *out);

/* Replay checksum of simulation state only. Start with previous = 0. */
uint64_t zpt_digest(uint64_t previous, uint32_t tick, const struct zpt_sample *sample);

struct zpt_profile {
    const char *name;
    float p50_ms, p95_ms, p99_ms, max_ms, hitch_threshold_ms;
    uint32_t max_hitches;
    uint64_t max_ram_bytes, max_vram_bytes;
};

extern const struct zpt_profile zpt_60fps, zpt_120fps;

struct zpt_stats {
    float p50_ms, p95_ms, p99_ms, max_ms;
    uint32_t hitch_count;
    uint64_t peak_ram_bytes, peak_vram_bytes;
};

/* Scratch has at least count floats and does not overlap the trace. */
uint32_t zpt_budget(const struct zpt_sample *trace, uint32_t count,
                    const struct zpt_profile *profile, float *scratch,
                    uint32_t capacity, struct zpt_stats *out);

struct zpt_revision {
    const struct zpt_sample *trace;
    uint32_t count;
    float p99_ms;
    uint64_t digest;
};

struct zpt_tolerance {
    float max_p99_regression_pct, max_trajectory_err_m;
    bool require_exact_digest;
};

uint32_t zpt_compare(const struct zpt_revision *golden, const struct zpt_revision *candidate,
                     const struct zpt_tolerance *tolerance);

#ifdef __cplusplus
}
#endif

#endif /* ZPLAYTEST_H */
