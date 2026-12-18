/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
/* Purpose: background C23 watcher/compiler, undo, status JSON, and overlay API for Redshift live creator mode. */
#ifndef SKY_COMBAT_OPENWORLD_REDSHIFT_LIVE_H
#define SKY_COMBAT_OPENWORLD_REDSHIFT_LIVE_H

#include "sky_combat/openworld_live_mod.h"
#include "sky_combat/openworld_redshift.h"
#include "sky_combat/rs_live_rules.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

enum {
    RS_LIVE_PATH_CAP = 1024u,
    RS_LIVE_ERR_CAP = 256u,
    RS_LIVE_GEN_LOG_CAP = 256u,
};

struct rs_live_gen_record {
    uint64_t generation;
    int tick;
    double compile_ms;
    double validate_ms;
    double activate_ms;
    double save_to_screen_ms;
    char sha3_prefix[17];
};

struct rs_live_metrics {
    uint64_t active_generation;
    uint64_t pending_generation;
    uint64_t compile_ok_count;
    uint64_t compile_err_count;
    uint64_t stale_discard_count;
    uint64_t undo_count;
    double compile_ms;
    double validate_ms;
    double activate_ms;
    double save_to_screen_ms;
    double reload_stall_ms;
    double gpu_ms;
    double fps;
    bool compiler_ready;
    bool compiling;
    bool error_active;
    int error_line;
    char error_file[128];
    char error_msg[RS_LIVE_ERR_CAP];
    char compiler_path[RS_LIVE_PATH_CAP];
    char rule_name[RS_LIVE_LABEL_CAP];
    char status_note[128];
    uint64_t look_generation;
    double look_compile_ms;
    bool look_error_active;
    int look_error_line;
    char look_error_msg[160];
};

struct rs_live_ctrl {
    bool enabled;
    bool overlay_visible;
    bool running;
    bool awaiting_first_present;
    bool external_only;
    char source_path[RS_LIVE_PATH_CAP];
    char publish_dir[RS_LIVE_PATH_CAP];
    char include_dir[RS_LIVE_PATH_CAP];
    char last_valid_path[RS_LIVE_PATH_CAP];
    char prev_valid_path[RS_LIVE_PATH_CAP];
    char status_json_path[RS_LIVE_PATH_CAP];
    char events_log_path[RS_LIVE_PATH_CAP];
    char compiler_path[RS_LIVE_PATH_CAP];
    char linker_path[RS_LIVE_PATH_CAP];
    char pch_path[RS_LIVE_PATH_CAP];
    bool compiler_is_clang;
    bool has_pch;
    bool has_lld;
    bool status_dirty;
    struct ow_live_host host;
    struct rs_live_metrics metrics;
    struct rs_live_output active_rules;
    void *active_handle;
    rs_live_flight_rules_fn active_fn;
    char active_bin_path[RS_LIVE_PATH_CAP];
    uint64_t pending_edit_us;
    uint64_t last_status_write_us;
    uint64_t next_gen;
    struct rs_live_gen_record gen_log[RS_LIVE_GEN_LOG_CAP];
    int gen_log_count;
    void *sync_opaque;
    void *thread_opaque;
};

/* Monotonic microsecond clock shared across live timing and benchmarks. */
uint64_t rs_live_now_us(void);

/* Current process resident memory in MiB for soak/leak accounting. */
double rs_live_rss_mb(void);

struct rs_proc_telemetry {
    double rss_mb;          /* WorkingSetSize (Win32) / VmRSS (Linux) */
    double private_mb;      /* PrivateUsage (Win32) / VmData (Linux) */
    uint32_t handle_count;  /* GetProcessHandleCount (Win32) / /proc/self/fd count (Linux) */
    uint32_t thread_count;  /* Toolhelp32 thread count (Win32) / /proc/self/status Threads (Linux) */
};

/* Cross-platform process memory, handle, and thread snapshot for soak telemetry. */
void rs_live_proc_telemetry(struct rs_proc_telemetry *out);

struct rs_bench_frame_timing {
    double submit_ms;       /* CPU render submission time */
    double gpu_complete_ms; /* GPU execution time (GL_TIME_ELAPSED) */
    double present_ms;      /* Visible swapchain presentation time (EndDrawing / SwapBuffers) */
    double total_frame_ms;  /* Full frame wall time */
    double vram_used_mb;    /* Optional NVIDIA GL_NVX_gpu_memory_info used VRAM, -1 if N/A */
    bool visible_window;    /* True when presenting to an actual visible OS window */
};

/* Resolve default source/include/publish paths and start background watcher. */
bool rs_live_ctrl_init(struct rs_live_ctrl *ctrl, const struct rs_launch_opts *opts);

/* Stop background watcher, unload live module, and release sync primitives. */
void rs_live_ctrl_shutdown(struct rs_live_ctrl *ctrl);

/* Render-thread frame-boundary poll: swaps any validated generation atomically.
 * Returns true iff a new generation became active on this frame. */
bool rs_live_ctrl_poll_frame(struct rs_live_ctrl *ctrl, struct rs_session *s,
                             double *stall_ms_out);

/* Called immediately after EndDrawing()/present so save-to-screen measures
 * the exact wall time from file save to first visible presented frame. */
void rs_live_ctrl_mark_presented(struct rs_live_ctrl *ctrl,
                                 const struct rs_session *s,
                                 double gpu_ms, double fps);

/* Evaluate the active C23 flight rules for the current frame (or ring event). */
void rs_live_ctrl_eval_frame(struct rs_live_ctrl *ctrl, struct rs_session *s);

/* Apply active C23 scoring rule once for a confirmed ring crossing. */
void rs_live_ctrl_eval_ring_crossing(struct rs_live_ctrl *ctrl,
                                     struct rs_session *s,
                                     int ring_index, float offset_m,
                                     float radius_m);

/* One-action undo: restore last valid (or previous valid) source file. */
bool rs_live_ctrl_undo(struct rs_live_ctrl *ctrl);

/* Atomic cross-platform file writer with Windows sharing-safe retry. */
bool rs_live_write_file_atomic(const char *path, const void *data, size_t len);

/* Direct synchronous compile+publish helper used by the native benchmark suite. */
bool rs_live_ctrl_compile_once(struct rs_live_ctrl *ctrl,
                               const char *source_bytes, size_t source_len,
                               uint64_t *compile_us_out,
                               bool *compiled_ok_out);

/* Compact developer overlay rendered in screen space (openworld_redshift_live_ui.c). */
void rs_live_draw_overlay(int width, int height, const struct rs_live_ctrl *ctrl,
                          const struct rs_session *s);

/* Native Windows/Linux hot-reload benchmark + error recovery + soak harness. */
bool rs_live_run_benchmark_suite(
    struct rs_session *s,
    const struct rs_launch_opts *opts,
    void (*render_cb)(void *ctx, const struct rs_session *s,
                      struct rs_bench_frame_timing *timing_out),
    void *render_ctx);

struct rs_combined_hooks {
    void (*render_frame_cb)(void *ctx, struct rs_session *s,
                            struct rs_bench_frame_timing *timing_out);
    bool (*poll_look_cb)(void *ctx, uint64_t *look_gen_out, bool *look_err_out);
    bool (*swap_glb_cb)(void *ctx, bool use_rival_mesh, char *active_name_out, size_t cap);
    bool (*audio_healthy_cb)(void *ctx, uint64_t *frames_rendered_out);
    const char *look_glsl_path;
};

/* Unified visible-window stress harness exercising audio, GLSL look reload,
 * C23 flight-rules reload + error recovery + scoring, mid-flight GLB swap,
 * and manual takeover at 90s / 10min / 30min. */
bool rs_live_run_combined_stress(struct rs_session *s,
                                 const struct rs_launch_opts *opts,
                                 const struct rs_combined_hooks *hooks,
                                 void *ctx);

#endif /* SKY_COMBAT_OPENWORLD_REDSHIFT_LIVE_H */
