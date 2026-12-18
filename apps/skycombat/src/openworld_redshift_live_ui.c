/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
/* Purpose: LIVE C23 developer overlay and native hot-reload benchmark/error-recovery/soak harness for Redshift. */
#include "sky_combat/openworld_redshift_live.h"
#include "sky_combat/openworld_redshift_font.h"
#include "raylib.h"

#include <inttypes.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef void (*rs_bench_render_fn)(void *ctx, const struct rs_session *s,
                                   struct rs_bench_frame_timing *timing_out);

static void draw_error_banner(int x, int y, int w, int sz,
                              const char *title, const char *msg,
                              const char *footer)
{
    float pad = (float)sz * 0.65f;
    float line_h = (float)sz * 1.28f;
    float bh = pad * 2.0f + line_h * 3.0f;
    Rectangle box = {(float)x, (float)y, (float)w, bh};
    DrawRectangleRounded(box, 0.14f, 8, (Color){72, 14, 18, 236});
    DrawRectangleRoundedLinesEx(box, 0.14f, 8, 1.5f, (Color){255, 98, 98, 255});
    rs_ui_draw_text_shadow(title, (float)x + pad, (float)y + pad,
                           (float)sz * 1.05f, (Color){255, 198, 126, 255}, true);
    rs_ui_draw_text_shadow(msg, (float)x + pad, (float)y + pad + line_h,
                           (float)sz * 0.94f, RAYWHITE, false);
    rs_ui_draw_text_shadow(footer, (float)x + pad, (float)y + pad + line_h * 2.0f,
                           (float)sz * 0.88f, (Color){222, 232, 242, 255}, false);
}

static void draw_error_box(int x, int y, int w, int sz,
                           const struct rs_live_metrics *m)
{
    const char *loc = m->error_line > 0
                          ? TextFormat("COMPILE ERROR  %s:%d", m->error_file, m->error_line)
                          : TextFormat("COMPILE ERROR  %s", m->error_file);
    draw_error_banner(x, y, w, sz, loc, m->error_msg,
                      "Last valid C23 rules still running  |  Press [U] to undo");
}

static void draw_glsl_error_box(int x, int y, int w, int sz,
                                const struct rs_live_metrics *m)
{
    const char *loc = m->look_error_line > 0
                          ? TextFormat("GLSL ERROR  line %d", m->look_error_line)
                          : "GLSL ERROR  look shader";
    const char *msg = m->look_error_msg[0] ? m->look_error_msg
                                           : "Shader compile failed";
    draw_error_banner(x, y, w, sz, loc, msg,
                      "Last valid GLSL look shader still running");
}

static const char *path_leaf(const char *path)
{
    const char *a = strrchr(path, '/');
    const char *b = strrchr(path, '\\');
    const char *sep = (b && (!a || b > a)) ? b : a;
    return sep ? sep + 1 : path;
}

static Color live_border_color(const struct rs_live_metrics *m)
{
    if (m->error_active || m->look_error_active)
        return (Color){248, 92, 92, 240};
    if (m->compiling)
        return (Color){250, 206, 72, 240};
    return (Color){78, 224, 178, 220};
}

static const char *live_badge_text(const struct rs_live_metrics *m)
{
    if (!m->compiler_ready)
        return "LIVE C23  (NO COMPILER)";
    if (m->compiling)
        return "LIVE C23  COMPILING...";
    if (m->error_active)
        return "LIVE C23  ERROR (SAFE)";
    if (m->look_error_active)
        return "LIVE C23  GLSL ERROR";
    return "LIVE C23";
}

static void draw_look_row(float tx, float ry, float sz,
                          const struct rs_live_metrics *m)
{
    if (m->look_error_active) {
        rs_ui_draw_text_shadow(
            TextFormat("GLSL ERROR  (Look Gen %" PRIu64 ")", m->look_generation),
            tx, ry, sz * 0.92f, (Color){255, 132, 118, 255}, true);
        return;
    }
    const char *txt = m->look_compile_ms > 0.0
                          ? TextFormat("Look Gen %" PRIu64 "   %.1f ms",
                                       m->look_generation, m->look_compile_ms)
                          : TextFormat("Look Gen %" PRIu64, m->look_generation);
    rs_ui_draw_text_shadow(txt, tx, ry, sz * 0.92f,
                           (Color){154, 232, 255, 255}, false);
}

static void draw_overlay_errors(int width, int height, float sz,
                                const struct rs_live_metrics *m)
{
    int ew = width - (int)(sz * 2.0f);
    if (ew > (int)(sz * 40.0f))
        ew = (int)(sz * 40.0f);
    int base_y = height - (int)(sz * 6.0f);
    if (m->error_active) {
        draw_error_box((int)sz, base_y, ew, (int)sz, m);
        base_y -= (int)(sz * 5.8f);
    }
    if (m->look_error_active)
        draw_glsl_error_box((int)sz, base_y, ew, (int)sz, m);
}

void rs_live_draw_overlay(int width, int height, const struct rs_live_ctrl *ctrl,
                          const struct rs_session *s)
{
    if (!ctrl || !ctrl->enabled || !ctrl->overlay_visible)
        return;
    const struct rs_live_metrics *m = &ctrl->metrics;
    bool has_look = m->look_generation > 0 || m->look_error_active;
    float sz = fmaxf(15.0f, (float)height / 52.0f);
    float pad = sz * 0.72f;
    float row_h = sz * 1.24f;
    float panel_w = sz * 17.5f;
    float x = (float)width - panel_w - sz;
    float y = sz * 5.2f;
    float panel_h = pad * 2.0f + row_h * (has_look ? 8.0f : 7.0f) + 4.0f;

    Color border = live_border_color(m);
    Rectangle box = {x, y, panel_w, panel_h};
    DrawRectangleRounded(box, 0.12f, 8, (Color){10, 14, 22, 212});
    DrawRectangleRoundedLinesEx(box, 0.12f, 8, 1.3f, Fade(border, 0.58f));
    DrawRectangleRounded((Rectangle){x + 3.0f, y + 8.0f, 3.5f, panel_h - 16.0f},
                         0.5f, 4, border);

    float tx = x + pad + 4.0f;
    float ry = y + pad;
    rs_ui_draw_text_shadow(live_badge_text(m), tx, ry, sz * 1.12f, border, true);
    ry += row_h + 3.0f;

    rs_ui_draw_text_shadow(TextFormat("Generation %" PRIu64 "   %s", m->active_generation,
                                      m->rule_name),
                           tx, ry, sz * 0.94f, RAYWHITE, true);
    ry += row_h;

    rs_ui_draw_text_shadow(m->compile_ms > 0.0 ? TextFormat("Compile %.0f ms", m->compile_ms)
                                               : "Compile --",
                           tx, ry, sz * 0.96f, (Color){184, 228, 255, 255}, false);
    ry += row_h;

    rs_ui_draw_text_shadow(m->save_to_screen_ms > 0.0
                               ? TextFormat("Save to screen %.0f ms", m->save_to_screen_ms)
                               : "Save to screen --",
                           tx, ry, sz * 0.96f, (Color){132, 245, 194, 255}, true);
    ry += row_h;

    rs_ui_draw_text_shadow(TextFormat("GPU %.1f ms", m->gpu_ms), tx, ry, sz * 0.94f,
                           (Color){222, 232, 242, 255}, false);
    ry += row_h;

    if (has_look) {
        draw_look_row(tx, ry, sz, m);
        ry += row_h;
    }

    rs_ui_draw_text_shadow(TextFormat("%.0f FPS   [U] Undo  [Tab] %s",
                                      m->fps, (s && s->manual) ? "Auto" : "Play"),
                           tx, ry, sz * 0.90f, (Color){206, 218, 232, 255}, false);
    ry += row_h;

    const char *src_hint =
        ctrl->source_path[0] ? ctrl->source_path : "examples/live/flight_rules.c";
    rs_ui_draw_text_shadow(TextFormat("File: %s   (Unranked)", path_leaf(src_hint)),
                           tx, ry, sz * 0.84f, (Color){164, 180, 198, 255}, false);

    draw_overlay_errors(width, height, sz, m);
}

static int cmp_double(const void *a, const void *b)
{
    double da = *(const double *)a;
    double db = *(const double *)b;
    return (da > db) - (da < db);
}

struct rs_stat_summary {
    double min_v;
    double p50;
    double p95;
    double p99;
    double max_v;
};

static struct rs_stat_summary summarize(const double *vals, int n)
{
    struct rs_stat_summary s = {0};
    if (!vals || n <= 0)
        return s;
    double *copy = (double *)malloc((size_t)n * sizeof(double));
    if (!copy)
        return s;
    memcpy(copy, vals, (size_t)n * sizeof(double));
    qsort(copy, (size_t)n, sizeof(double), cmp_double);
    s.min_v = copy[0];
    s.p50 = copy[(int)((n - 1) * 0.50)];
    s.p95 = copy[(int)((n - 1) * 0.95)];
    s.p99 = copy[(int)((n - 1) * 0.99)];
    s.max_v = copy[n - 1];
    free(copy);
    return s;
}

enum { RS_SOAK_SAMPLE_CAP = 262144 };

struct rs_sample_buf {
    double *vals;
    int count;
    int cap;
    uint64_t seen;
    double max_v;
};

static void sample_buf_push(struct rs_sample_buf *sb, double v)
{
    if (sb->seen == 0 || v > sb->max_v)
        sb->max_v = v;
    sb->seen++;
    if (sb->count < sb->cap) {
        sb->vals[sb->count++] = v;
        return;
    }
    if (sb->cap < RS_SOAK_SAMPLE_CAP) {
        int next_cap = sb->cap > 0 ? sb->cap * 2 : 4096;
        if (next_cap > RS_SOAK_SAMPLE_CAP)
            next_cap = RS_SOAK_SAMPLE_CAP;
        double *nv = (double *)realloc(sb->vals, (size_t)next_cap * sizeof(double));
        if (nv) {
            sb->vals = nv;
            sb->cap = next_cap;
            sb->vals[sb->count++] = v;
            return;
        }
    }
    if (sb->cap > 0) {
        uint64_t slot = (sb->seen * 2654435761ull) % (uint64_t)sb->cap;
        sb->vals[slot] = v;
    }
}

static struct rs_stat_summary sample_buf_summarize(const struct rs_sample_buf *sb)
{
    struct rs_stat_summary out = summarize(sb->vals, sb->count);
    if (sb->seen > 0 && sb->max_v > out.max_v)
        out.max_v = sb->max_v;
    return out;
}

static void sample_buf_clear(struct rs_sample_buf *sb)
{
    sb->count = 0;
    sb->seen = 0;
    sb->max_v = 0.0;
}

static void sample_buf_free(struct rs_sample_buf *sb)
{
    free(sb->vals);
    memset(sb, 0, sizeof(*sb));
}

static size_t format_valid_variant(char *buf, size_t cap, int idx)
{
    float r = 0.25f + 0.70f * (float)(idx % 7) / 6.0f;
    float g = 0.30f + 0.65f * (float)((idx * 3) % 7) / 6.0f;
    float b = 0.40f + 0.55f * (float)((idx * 5) % 7) / 6.0f;
    int pts = 250 + (idx % 5) * 50;
    int n = snprintf(
        buf, cap,
        "#include \"sky_combat/rs_live_rules.h\"\n"
        "RS_LIVE_MODULE_BOILERPLATE()\n"
        "ZGM_EXPORT void rs_live_flight_rules(const struct rs_live_input *in,\n"
        "                                     struct rs_live_output *out)\n"
        "{\n"
        "    rs_live_set_text(out->rule_name, \"BENCH GEN %d\");\n"
        "    rs_live_set_rgb(out->trail_rgb, %.3ff, %.3ff, %.3ff);\n"
        "    out->trail_intensity = 1.4f;\n"
        "    out->trail_always_on = 0.4f;\n"
        "    if (in->ring_crossed) {\n"
        "        out->ring_points = (in->ring_center_ratio < 0.35f) ? %d : %d;\n"
        "        out->next_combo = in->current_combo + 1;\n"
        "        out->ring_burst_intensity = 2.0f;\n"
        "        rs_live_set_rgb(out->ring_burst_rgb, 1.0f, 0.82f, 0.18f);\n"
        "        rs_live_set_text(out->ring_callout, \"BULLSEYE 2X!\");\n"
        "    }\n"
        "}\n",
        idx + 1, (double)r, (double)g, (double)b, pts * 2, pts);
    return n > 0 && (size_t)n < cap ? (size_t)n : 0;
}

static size_t format_error_variant(char *buf, size_t cap, int idx)
{
    int n = snprintf(
        buf, cap,
        "#include \"sky_combat/rs_live_rules.h\"\n"
        "RS_LIVE_MODULE_BOILERPLATE()\n"
        "ZGM_EXPORT void rs_live_flight_rules(const struct rs_live_input *in,\n"
        "                                     struct rs_live_output *out)\n"
        "{\n"
        "    (void)in;\n"
        "    out->trail_intensity = intentional_syntax_error_%d\n"
        "}\n",
        idx + 1);
    return n > 0 && (size_t)n < cap ? (size_t)n : 0;
}

struct bench_series {
    int count;
    bool visible_window;
    double *comp_ms;
    double *val_ms;
    double *act_ms;
    double *submit_ms;
    double *gpu_ms;
    double *present_ms;
    double *sts_ms;
    double *stall_ms;
    int valid_passed;
    int unintended_resets;
    int duplicate_scores;
    int stale_activations;
    int scoring_checks_passed;
    int scoring_checks_total;
};

struct bench_res_track {
    double rss_start_mb;
    double rss_peak_mb;
    double rss_end_mb;
    double private_start_mb;
    double private_peak_mb;
    double private_end_mb;
    double vram_start_mb;
    double vram_peak_mb;
    double vram_end_mb;
    bool has_vram;
    uint32_t threads_start;
    uint32_t threads_peak;
    uint32_t threads_end;
    uint32_t handles_start;
    uint32_t handles_peak;
    uint32_t handles_end;
};

struct bench_ring_probe {
    struct rs_session *sess;
    bool pending_post_reload;
    int saved_score;
    int saved_combo;
    int ring_a;
    int ring_b;
    int check_seq;
};

struct bench_err_accounting {
    int errors_injected;
    int errors_detected;
    int errors_recovered;
    int errors_timed_out;
};

struct bench_soak_result {
    uint64_t frames;
    uint64_t reloads_ok;
    uint64_t errors_injected;
    uint64_t errors_detected;
    uint64_t errors_recovered;
    uint64_t errors_timed_out;
    uint64_t gen_monotonic_violations;
    struct rs_stat_summary frame_ms;
    struct rs_stat_summary gpu_ms;
};

static bool bench_alloc(struct bench_series *b, int n)
{
    memset(b, 0, sizeof(*b));
    b->count = n;
    b->comp_ms = (double *)calloc((size_t)n, sizeof(double));
    b->val_ms = (double *)calloc((size_t)n, sizeof(double));
    b->act_ms = (double *)calloc((size_t)n, sizeof(double));
    b->submit_ms = (double *)calloc((size_t)n, sizeof(double));
    b->gpu_ms = (double *)calloc((size_t)n, sizeof(double));
    b->present_ms = (double *)calloc((size_t)n, sizeof(double));
    b->sts_ms = (double *)calloc((size_t)n, sizeof(double));
    b->stall_ms = (double *)calloc((size_t)n, sizeof(double));
    return b->comp_ms && b->val_ms && b->act_ms && b->submit_ms &&
           b->gpu_ms && b->present_ms && b->sts_ms && b->stall_ms;
}

static void bench_free(struct bench_series *b)
{
    free(b->comp_ms);
    free(b->val_ms);
    free(b->act_ms);
    free(b->submit_ms);
    free(b->gpu_ms);
    free(b->present_ms);
    free(b->sts_ms);
    free(b->stall_ms);
}

static void res_track_init(struct bench_res_track *rt)
{
    memset(rt, 0, sizeof(*rt));
    struct rs_proc_telemetry pt;
    rs_live_proc_telemetry(&pt);
    rt->rss_start_mb = pt.rss_mb;
    rt->rss_peak_mb = pt.rss_mb;
    rt->rss_end_mb = pt.rss_mb;
    rt->private_start_mb = pt.private_mb;
    rt->private_peak_mb = pt.private_mb;
    rt->private_end_mb = pt.private_mb;
    rt->vram_start_mb = -1.0;
    rt->vram_peak_mb = -1.0;
    rt->vram_end_mb = -1.0;
    rt->has_vram = false;
    rt->threads_start = pt.thread_count;
    rt->threads_peak = pt.thread_count;
    rt->threads_end = pt.thread_count;
    rt->handles_start = pt.handle_count;
    rt->handles_peak = pt.handle_count;
    rt->handles_end = pt.handle_count;
}

static void res_track_update_vram(struct bench_res_track *rt, double vram_mb)
{
    if (vram_mb < 0.0)
        return;
    if (!rt->has_vram) {
        rt->vram_start_mb = vram_mb;
        rt->vram_peak_mb = vram_mb;
        rt->has_vram = true;
    } else if (vram_mb > rt->vram_peak_mb) {
        rt->vram_peak_mb = vram_mb;
    }
    rt->vram_end_mb = vram_mb;
}

static void res_track_sample(struct bench_res_track *rt,
                             struct rs_proc_telemetry *pt_out)
{
    struct rs_proc_telemetry pt;
    rs_live_proc_telemetry(&pt);
    if (pt.rss_mb > rt->rss_peak_mb)
        rt->rss_peak_mb = pt.rss_mb;
    if (pt.private_mb > rt->private_peak_mb)
        rt->private_peak_mb = pt.private_mb;
    if (pt.thread_count > rt->threads_peak)
        rt->threads_peak = pt.thread_count;
    if (pt.handle_count > rt->handles_peak)
        rt->handles_peak = pt.handle_count;
    rt->rss_end_mb = pt.rss_mb;
    rt->private_end_mb = pt.private_mb;
    rt->threads_end = pt.thread_count;
    rt->handles_end = pt.handle_count;
    if (pt_out)
        *pt_out = pt;
}

static void bench_call_render(rs_bench_render_fn render_cb, void *render_ctx,
                              const struct rs_session *s,
                              struct rs_bench_frame_timing *out)
{
    memset(out, 0, sizeof(*out));
    out->vram_used_mb = -1.0;
    uint64_t t0 = rs_live_now_us();
    if (render_cb)
        render_cb(render_ctx, s, out);
    uint64_t t1 = rs_live_now_us();
    if (out->total_frame_ms <= 0.0)
        out->total_frame_ms = (double)(t1 >= t0 ? (t1 - t0) : 0) / 1000.0;
}

static void bench_keep_flying(struct rs_session *s)
{
    rs_sim_step_frame(s, 0.0f, 0.0f, 0.72f);
    if (s->failed || s->completed) {
        s->failed = false;
        s->completed = false;
        s->pilot.pos.y = fmaxf(s->pilot.pos.y, 45.0f);
    }
}

static bool bench_write_source(const char *path, const char *bytes, size_t len,
                               bool atomic_rename)
{
    if (atomic_rename)
        return rs_live_write_file_atomic(path, bytes, len);
    for (int attempt = 0; attempt < 8; ++attempt) {
        FILE *f = fopen(path, "wb");
        if (f) {
            size_t wrote = fwrite(bytes, 1, len, f);
            int close_rc = fclose(f);
            if (wrote == len && close_rc == 0)
                return true;
        }
    }
    return false;
}

static void bench_ring_crossed_cb(struct rs_session *s, int ring_idx,
                                  float offset_m, float radius_m, void *ctx)
{
    rs_live_ctrl_eval_ring_crossing((struct rs_live_ctrl *)ctx, s, ring_idx,
                                    offset_m, radius_m);
}

static int bench_expected_ring_points(int variant_idx, bool bullseye)
{
    int pts = 250 + (variant_idx % 5) * 50;
    return bullseye ? pts * 2 : pts;
}

static void bench_record_scoring_check(struct bench_series *b, bool passed)
{
    b->scoring_checks_total++;
    if (passed)
        b->scoring_checks_passed++;
    else
        b->duplicate_scores++;
}

static void bench_place_before_ring(struct rs_session *probe, int ring_idx,
                                    float offset_ratio)
{
    const struct rs_ring *ring = &probe->rings[ring_idx];
    struct rs_basis rb = rs_basis_facing(ring->pos, ring->fwd, 0.0f);
    float offset_m = ring->radius * offset_ratio;
    probe->pilot.pos =
        rs_v3_mad(rs_v3_mad(ring->pos, rb.z, -0.35f), rb.x, offset_m);
    float horiz = sqrtf(rb.z.x * rb.z.x + rb.z.z * rb.z.z);
    probe->pilot.yaw = atan2f(rb.z.x, rb.z.z);
    probe->pilot.flight = atan2f(rb.z.y, fmaxf(horiz, 1e-4f));
    probe->pilot.roll = 0.0f;
    probe->pilot.rate = 0.0f;
    probe->pilot.load = cosf(probe->pilot.flight);
    probe->pilot.speed = 60.0f;
    probe->prev_pilot = probe->pilot;
}

static void bench_step_through_ring(struct rs_session *probe, int ring_idx,
                                    int max_substeps)
{
    float pitch_cmd = probe->pilot.flight / 0.56f;
    if (pitch_cmd > 1.0f)
        pitch_cmd = 1.0f;
    if (pitch_cmd < -1.0f)
        pitch_cmd = -1.0f;
    for (int st = 0; st < max_substeps; ++st) {
        if (probe->tick >= RS_MAX_TICKS - 16)
            probe->tick = RS_GAMEPLAY_START;
        rs_sim_step_substep(probe, 0.0f, pitch_cmd, 0.72f);
        if (probe->rings[ring_idx].cleared)
            break;
    }
}

static void bench_reset_probe_race(struct rs_session *probe, int ring_a,
                                   int ring_b)
{
    probe->manual = true;
    probe->auto_ring_race = false;
    probe->gameplay_demo = false;
    probe->replaying_input = false;
    probe->bridge_challenge = false;
    probe->ring_race = true;
    probe->easy_assist = false;
    probe->failed = false;
    probe->completed = false;
    probe->menu_open = false;
    probe->end_tick = RS_MAX_TICKS;
    probe->tick = RS_GAMEPLAY_START;
    probe->rings[ring_a].cleared = false;
    probe->rings[ring_b].cleared = false;
    probe->next_ring = ring_a;
}

static void bench_verify_ring_pre_reload(struct rs_live_ctrl *ctrl,
                                         struct bench_ring_probe *rp,
                                         struct bench_series *b,
                                         int variant_idx)
{
    struct rs_session *probe = rp->sess;
    if (!probe || probe->ring_count < 4)
        return;
    int ring_a = 2;
    int ring_b = 3;
    bench_reset_probe_race(probe, ring_a, ring_b);
    rs_live_ctrl_eval_frame(ctrl, probe);

    /* Case 1: Confirmed bullseye crossing (cleared: false -> true). */
    int expected = bench_expected_ring_points(variant_idx, true);
    int s0 = probe->score;
    int c0 = probe->combo;
    bench_place_before_ring(probe, ring_a, 0.15f);
    bench_step_through_ring(probe, ring_a, 4);
    bool case1_ok = probe->rings[ring_a].cleared &&
                    (probe->score - s0) == expected &&
                    (probe->combo - c0) == 1;
    bench_record_scoring_check(b, case1_ok);

    /* Case 2: Repeated evaluation/traversal on the SAME already-cleared ring. */
    int s1 = probe->score;
    int c1 = probe->combo;
    rs_sim_step_substep(probe, 0.0f, 0.0f, 0.72f);
    rs_sim_step_substep(probe, 0.0f, 0.0f, 0.72f);
    bench_place_before_ring(probe, ring_a, 0.15f);
    for (int st = 0; st < 4; ++st)
        rs_sim_step_substep(probe, 0.0f, probe->pilot.flight / 0.56f, 0.72f);
    rs_live_ctrl_eval_frame(ctrl, probe);
    bool case2_ok = probe->rings[ring_a].cleared &&
                    probe->score == s1 && probe->combo == c1;
    bench_record_scoring_check(b, case2_ok);

    rp->pending_post_reload = true;
    rp->saved_score = probe->score;
    rp->saved_combo = probe->combo;
    rp->ring_a = ring_a;
    rp->ring_b = ring_b;
}

static void bench_verify_ring_post_reload(struct rs_live_ctrl *ctrl,
                                          struct bench_ring_probe *rp,
                                          struct bench_series *b,
                                          int variant_idx)
{
    struct rs_session *probe = rp->sess;
    rp->pending_post_reload = false;
    if (!probe || rp->ring_b >= probe->ring_count)
        return;

    /* Case 3: Hot-reload immediately after crossing -> zero re-award, prior score intact. */
    rs_live_ctrl_eval_frame(ctrl, probe);
    for (int f = 0; f < 3; ++f) {
        if (probe->tick >= RS_MAX_TICKS - 16)
            probe->tick = RS_GAMEPLAY_START;
        rs_sim_step_frame(probe, 0.0f, 0.0f, 0.72f);
    }
    bool case3_ok = probe->score == rp->saved_score &&
                    probe->combo == rp->saved_combo;
    bench_record_scoring_check(b, case3_ok);

    /* Case 4: Subsequent new ring crossing under the new generation -> applied ONCE. */
    bool bullseye = ((rp->check_seq++) & 1) != 0;
    float ratio = bullseye ? 0.15f : 0.60f;
    int expected = bench_expected_ring_points(variant_idx, bullseye);
    int s2 = probe->score;
    int c2 = probe->combo;
    bool ready = probe->next_ring == rp->ring_b &&
                 !probe->rings[rp->ring_b].cleared;
    bench_place_before_ring(probe, rp->ring_b, ratio);
    bench_step_through_ring(probe, rp->ring_b, 4);
    rs_sim_step_substep(probe, 0.0f, 0.0f, 0.72f);
    rs_sim_step_substep(probe, 0.0f, 0.0f, 0.72f);
    bool case4_ok = ready && probe->rings[rp->ring_b].cleared &&
                    (probe->score - s2) == expected &&
                    (probe->combo - c2) == 1;
    bench_record_scoring_check(b, case4_ok);
}

static void bench_verify_ring_scoring(struct rs_live_ctrl *ctrl,
                                      struct rs_session *s,
                                      struct bench_ring_probe *rp,
                                      struct bench_series *b,
                                      int variant_idx,
                                      rs_bench_render_fn render_cb,
                                      void *render_ctx)
{
    if (!rp->pending_post_reload)
        return;
    char src[2048];
    size_t slen = format_valid_variant(src, sizeof(src), variant_idx);
    (void)bench_write_source(ctrl->source_path, src, slen, true);
    uint64_t deadline = rs_live_now_us() + 15000000ull;
    bool swapped = false;
    while (!swapped && rs_live_now_us() < deadline) {
        swapped = rs_live_ctrl_poll_frame(ctrl, s, NULL);
        struct rs_bench_frame_timing ft;
        bench_call_render(render_cb, render_ctx, s, &ft);
        bench_keep_flying(s);
    }
    if (swapped)
        bench_verify_ring_post_reload(ctrl, rp, b, variant_idx);
    else
        bench_record_scoring_check(b, false);
}

static void bench_record_reload(struct rs_live_ctrl *ctrl, struct rs_session *s,
                                struct bench_ring_probe *rp,
                                struct bench_series *b, int i, bool swapped,
                                uint64_t *prev_gen, int tick_before,
                                int score_before, uint64_t t_save,
                                uint64_t t_vis, double stall,
                                const struct rs_bench_frame_timing *ft)
{
    if (swapped) {
        b->valid_passed++;
        if (ctrl->host.active_generation <= *prev_gen)
            b->stale_activations++;
        *prev_gen = ctrl->host.active_generation;
    }
    if (s->tick < tick_before || s->score < score_before)
        b->unintended_resets++;
    if (ft->visible_window)
        b->visible_window = true;
    b->comp_ms[i] = ctrl->metrics.compile_ms;
    b->val_ms[i] = ctrl->metrics.validate_ms;
    b->act_ms[i] = ctrl->metrics.activate_ms;
    b->submit_ms[i] = ft->submit_ms;
    b->gpu_ms[i] = ft->gpu_complete_ms;
    b->present_ms[i] = ft->present_ms;
    b->sts_ms[i] = (double)(t_vis >= t_save ? (t_vis - t_save) : 0) / 1000.0;
    b->stall_ms[i] = stall;
    if (swapped) {
        if (rp->pending_post_reload)
            bench_verify_ring_post_reload(ctrl, rp, b, i);
        else if ((i % 25) == 0)
            bench_verify_ring_pre_reload(ctrl, rp, b, i);
    }
}

static void bench_run_valid_reloads(
    struct rs_live_ctrl *ctrl, struct rs_session *s,
    struct bench_ring_probe *rp, struct bench_series *b,
    struct bench_res_track *rt, rs_bench_render_fn render_cb, void *render_ctx)
{
    char src[2048];
    uint64_t prev_gen = ctrl->host.active_generation;
    for (int w = 0; w < 30; ++w) {
        struct rs_bench_frame_timing ft;
        bench_call_render(render_cb, render_ctx, s, &ft);
        if (ft.visible_window)
            b->visible_window = true;
        res_track_update_vram(rt, ft.vram_used_mb);
        bench_keep_flying(s);
    }
    for (int i = 0; i < b->count; ++i) {
        size_t slen = format_valid_variant(src, sizeof(src), i);
        int tick_before = s->tick;
        int score_before = s->score;
        uint64_t t_save = rs_live_now_us();
        (void)bench_write_source(ctrl->source_path, src, slen, (i & 1) != 0);

        bool swapped = false;
        double stall = 0.0;
        struct rs_bench_frame_timing ft = {0};
        ft.vram_used_mb = -1.0;
        uint64_t t_vis = t_save;
        uint64_t deadline = t_save + 15000000ull;
        while (!swapped && rs_live_now_us() < deadline) {
            swapped = rs_live_ctrl_poll_frame(ctrl, s, &stall);
            bench_call_render(render_cb, render_ctx, s, &ft);
            if (swapped)
                t_vis = rs_live_now_us();
            res_track_update_vram(rt, ft.vram_used_mb);
            bench_keep_flying(s);
        }
        if (!swapped)
            t_vis = rs_live_now_us();
        double fps = ft.total_frame_ms > 0.0 ? 1000.0 / ft.total_frame_ms : 60.0;
        rs_live_ctrl_mark_presented(ctrl, s, ft.gpu_complete_ms, fps);
        bench_record_reload(ctrl, s, rp, b, i, swapped, &prev_gen, tick_before,
                            score_before, t_save, t_vis, stall, &ft);
        if ((i % 50) == 0)
            res_track_sample(rt, NULL);
    }
    bench_verify_ring_scoring(ctrl, s, rp, b, b->count, render_cb, render_ctx);
}

static bool bench_wait_compile_error(struct rs_live_ctrl *ctrl,
                                     struct rs_session *s, uint64_t prev_errs,
                                     struct bench_res_track *rt,
                                     rs_bench_render_fn render_cb,
                                     void *render_ctx, bool *swapped_out)
{
    uint64_t deadline = rs_live_now_us() + 15000000ull;
    bool swapped = false;
    while (ctrl->metrics.compile_err_count == prev_errs &&
           rs_live_now_us() < deadline) {
        if (rs_live_ctrl_poll_frame(ctrl, s, NULL))
            swapped = true;
        struct rs_bench_frame_timing ft;
        bench_call_render(render_cb, render_ctx, s, &ft);
        res_track_update_vram(rt, ft.vram_used_mb);
        bench_keep_flying(s);
    }
    *swapped_out = swapped;
    return ctrl->metrics.compile_err_count > prev_errs;
}

static bool bench_wait_valid_swap(struct rs_live_ctrl *ctrl,
                                  struct rs_session *s,
                                  struct bench_res_track *rt,
                                  rs_bench_render_fn render_cb,
                                  void *render_ctx)
{
    uint64_t deadline = rs_live_now_us() + 15000000ull;
    bool swapped = false;
    while (!swapped && rs_live_now_us() < deadline) {
        swapped = rs_live_ctrl_poll_frame(ctrl, s, NULL);
        struct rs_bench_frame_timing ft;
        bench_call_render(render_cb, render_ctx, s, &ft);
        res_track_update_vram(rt, ft.vram_used_mb);
        bench_keep_flying(s);
    }
    return swapped;
}

static void bench_run_errors(struct rs_live_ctrl *ctrl, struct rs_session *s,
                             int err_iters, int recovery_seed,
                             struct bench_res_track *rt,
                             rs_bench_render_fn render_cb, void *render_ctx,
                             struct bench_err_accounting *ea)
{
    memset(ea, 0, sizeof(*ea));
    char src[2048];
    for (int i = 0; i < err_iters; ++i) {
        ea->errors_injected++;
        uint64_t gen_before = ctrl->host.active_generation;
        uint64_t prev_errs = ctrl->metrics.compile_err_count;
        size_t slen = format_error_variant(src, sizeof(src), i);
        (void)bench_write_source(ctrl->source_path, src, slen, (i & 1) != 0);

        bool err_swapped = false;
        bool err_seen = bench_wait_compile_error(
            ctrl, s, prev_errs, rt, render_cb, render_ctx, &err_swapped);
        bool detected = err_seen && !err_swapped && ctrl->host.active &&
                        ctrl->host.active_generation == gen_before &&
                        ctrl->metrics.error_active;
        if (detected)
            ea->errors_detected++;
        else
            ea->errors_timed_out++;

        size_t vlen = format_valid_variant(src, sizeof(src), recovery_seed + i);
        (void)bench_write_source(ctrl->source_path, src, vlen, (i & 1) == 0);
        bool rec_swapped =
            bench_wait_valid_swap(ctrl, s, rt, render_cb, render_ctx);
        bool recovered = rec_swapped && ctrl->host.active &&
                         ctrl->host.active_generation > gen_before &&
                         !ctrl->metrics.error_active;
        if (detected && recovered)
            ea->errors_recovered++;
        else if (!recovered)
            ea->errors_timed_out++;
    }
    res_track_sample(rt, NULL);
}

struct bench_soak_state {
    uint64_t t_start;
    uint64_t t_end;
    uint64_t next_sample_us;
    uint64_t next_edit_us;
    uint64_t next_err_us;
    uint64_t last_gen;
    uint64_t soak_err_base;
    uint64_t err_gen_before;
    uint64_t err_count_before;
    uint64_t err_inject_us;
    uint64_t err_recover_us;
    bool awaiting_err;
    bool awaiting_err_recovery;
    int seed_offset;
    int edit_n;
    int err_n;
    int last_variant_idx;
    int prev_tick;
    int prev_score;
    double last_vram_mb;
    char telemetry_path[RS_LIVE_PATH_CAP];
    struct rs_sample_buf all_frame_ms;
    struct rs_sample_buf all_gpu_ms;
    struct rs_sample_buf win_frame_ms;
    struct rs_sample_buf win_gpu_ms;
};

static void soak_emit_jsonl(const struct bench_soak_state *st,
                            const struct rs_live_ctrl *ctrl,
                            const struct bench_soak_result *res,
                            struct bench_res_track *rt, uint64_t now)
{
    struct rs_proc_telemetry pt;
    res_track_sample(rt, &pt);
    struct rs_stat_summary wf = sample_buf_summarize(&st->win_frame_ms);
    struct rs_stat_summary wg = sample_buf_summarize(&st->win_gpu_ms);
    double elapsed_s = (double)(now >= st->t_start ? (now - st->t_start) : 0) / 1e6;
    uint64_t soak_errs = ctrl->metrics.compile_err_count >= st->soak_err_base
                             ? ctrl->metrics.compile_err_count - st->soak_err_base
                             : 0;
    FILE *f = fopen(st->telemetry_path, "ab");
    if (!f)
        return;
    (void)fprintf(
        f,
        "{\"elapsed_s\":%.2f,\"frames\":%" PRIu64 ",\"reloads_ok\":%" PRIu64
        ",\"reloads_err\":%" PRIu64 ",\"active_gen\":%" PRIu64
        ",\"rss_mb\":%.2f,\"private_mb\":%.2f,\"vram_used_mb\":%.2f"
        ",\"threads\":%" PRIu32 ",\"handles\":%" PRIu32
        ",\"frame_p50_ms\":%.3f,\"frame_p95_ms\":%.3f"
        ",\"gpu_p50_ms\":%.3f,\"gpu_p95_ms\":%.3f}\n",
        elapsed_s, res->frames, res->reloads_ok, soak_errs,
        ctrl->host.active_generation, pt.rss_mb, pt.private_mb,
        st->last_vram_mb, pt.thread_count, pt.handle_count,
        wf.p50, wf.p95, wg.p50, wg.p95);
    (void)fclose(f);
}

static void soak_write_valid(struct bench_soak_state *st,
                             struct rs_live_ctrl *ctrl)
{
    char src[2048];
    int variant = st->seed_offset + st->edit_n++;
    st->last_variant_idx = variant;
    size_t slen = format_valid_variant(src, sizeof(src), variant);
    (void)bench_write_source(ctrl->source_path, src, slen, (st->edit_n & 1) != 0);
}

static void soak_advance_err_state(struct bench_soak_state *st,
                                   struct rs_live_ctrl *ctrl,
                                   struct bench_soak_result *res,
                                   uint64_t now)
{
    if (st->awaiting_err) {
        bool err_caught = ctrl->metrics.compile_err_count > st->err_count_before &&
                          ctrl->metrics.error_active &&
                          ctrl->host.active_generation == st->err_gen_before;
        if (err_caught) {
            res->errors_detected++;
            soak_write_valid(st, ctrl);
            st->awaiting_err = false;
            st->awaiting_err_recovery = true;
            st->err_recover_us = now;
            st->next_edit_us = now + 10000000ull;
        } else if (now >= st->err_inject_us + 15000000ull) {
            res->errors_timed_out++;
            soak_write_valid(st, ctrl);
            st->awaiting_err = false;
            st->next_edit_us = now + 10000000ull;
        }
        return;
    }
    if (st->awaiting_err_recovery && now >= st->err_recover_us + 15000000ull) {
        res->errors_timed_out++;
        st->awaiting_err_recovery = false;
    }
}

static void soak_maybe_inject_edit(struct bench_soak_state *st,
                                   struct rs_live_ctrl *ctrl,
                                   struct bench_soak_result *res,
                                   uint64_t now)
{
    if (st->awaiting_err || st->awaiting_err_recovery) {
        soak_advance_err_state(st, ctrl, res, now);
        return;
    }
    if (now >= st->next_err_us && now + 30000000ull <= st->t_end) {
        char src[2048];
        st->err_gen_before = ctrl->host.active_generation;
        st->err_count_before = ctrl->metrics.compile_err_count;
        size_t slen = format_error_variant(src, sizeof(src), st->err_n++);
        (void)bench_write_source(ctrl->source_path, src, slen, (st->err_n & 1) != 0);
        res->errors_injected++;
        st->awaiting_err = true;
        st->err_inject_us = now;
        st->next_err_us = now + 120000000ull;
        st->next_edit_us = now + 10000000ull;
        return;
    }
    if (now >= st->next_edit_us) {
        soak_write_valid(st, ctrl);
        st->next_edit_us = now + 10000000ull;
    }
}

static void soak_on_swap(struct bench_soak_state *st,
                         struct rs_live_ctrl *ctrl,
                         struct bench_ring_probe *rp,
                         struct bench_series *b,
                         struct bench_soak_result *res)
{
    res->reloads_ok++;
    if (ctrl->host.active_generation <= st->last_gen)
        res->gen_monotonic_violations++;
    st->last_gen = ctrl->host.active_generation;
    if (st->awaiting_err_recovery && !ctrl->metrics.error_active) {
        res->errors_recovered++;
        st->awaiting_err_recovery = false;
    }
    if (rp->pending_post_reload)
        bench_verify_ring_post_reload(ctrl, rp, b, st->last_variant_idx);
    else
        bench_verify_ring_pre_reload(ctrl, rp, b, st->last_variant_idx);
}

static void soak_drain_inflight_err(struct bench_soak_state *st,
                                    struct rs_live_ctrl *ctrl,
                                    struct rs_session *s,
                                    struct bench_ring_probe *rp,
                                    struct bench_series *b,
                                    struct bench_res_track *rt,
                                    rs_bench_render_fn render_cb,
                                    void *render_ctx,
                                    struct bench_soak_result *res)
{
    uint64_t deadline = rs_live_now_us() + 20000000ull;
    while ((st->awaiting_err || st->awaiting_err_recovery) &&
           rs_live_now_us() < deadline) {
        uint64_t now = rs_live_now_us();
        soak_advance_err_state(st, ctrl, res, now);
        if (rs_live_ctrl_poll_frame(ctrl, s, NULL))
            soak_on_swap(st, ctrl, rp, b, res);
        struct rs_bench_frame_timing ft;
        bench_call_render(render_cb, render_ctx, s, &ft);
        res_track_update_vram(rt, ft.vram_used_mb);
        bench_keep_flying(s);
    }
}

static void bench_run_soak(
    struct rs_live_ctrl *ctrl, struct rs_session *s,
    struct bench_ring_probe *rp, struct bench_series *b,
    struct bench_res_track *rt, int soak_secs, int seed_offset,
    rs_bench_render_fn render_cb, void *render_ctx,
    struct bench_soak_result *res)
{
    memset(res, 0, sizeof(*res));
    if (soak_secs <= 0)
        return;

    struct bench_soak_state st;
    memset(&st, 0, sizeof(st));
    st.t_start = rs_live_now_us();
    st.t_end = st.t_start + (uint64_t)soak_secs * 1000000ull;
    st.next_sample_us = st.t_start + 10000000ull;
    st.next_edit_us = st.t_start + 10000000ull;
    st.next_err_us = st.t_start + 120000000ull;
    st.last_gen = ctrl->host.active_generation;
    st.soak_err_base = ctrl->metrics.compile_err_count;
    st.seed_offset = seed_offset;
    st.last_variant_idx = seed_offset;
    st.prev_tick = s->tick;
    st.prev_score = s->score;
    st.last_vram_mb = -1.0;

    if (snprintf(st.telemetry_path, sizeof(st.telemetry_path),
                 "%s/soak_telemetry.jsonl", ctrl->publish_dir) <
        (int)sizeof(st.telemetry_path))
        (void)remove(st.telemetry_path);

    /* Ensure clean valid generation before soak loop begins. */
    soak_write_valid(&st, ctrl);

    while (rs_live_now_us() < st.t_end) {
        uint64_t now = rs_live_now_us();
        soak_maybe_inject_edit(&st, ctrl, res, now);
        if (rs_live_ctrl_poll_frame(ctrl, s, NULL))
            soak_on_swap(&st, ctrl, rp, b, res);

        struct rs_bench_frame_timing ft;
        bench_call_render(render_cb, render_ctx, s, &ft);
        if (ft.visible_window)
            b->visible_window = true;
        res_track_update_vram(rt, ft.vram_used_mb);
        st.last_vram_mb = ft.vram_used_mb;
        sample_buf_push(&st.all_frame_ms, ft.total_frame_ms);
        sample_buf_push(&st.all_gpu_ms, ft.gpu_complete_ms);
        sample_buf_push(&st.win_frame_ms, ft.total_frame_ms);
        sample_buf_push(&st.win_gpu_ms, ft.gpu_complete_ms);
        res->frames++;

        bench_keep_flying(s);
        if (s->tick < st.prev_tick || s->score < st.prev_score)
            b->unintended_resets++;
        st.prev_tick = s->tick;
        st.prev_score = s->score;

        if (now >= st.next_sample_us) {
            soak_emit_jsonl(&st, ctrl, res, rt, now);
            sample_buf_clear(&st.win_frame_ms);
            sample_buf_clear(&st.win_gpu_ms);
            st.next_sample_us = now + 10000000ull;
        }
    }
    soak_drain_inflight_err(&st, ctrl, s, rp, b, rt, render_cb, render_ctx, res);
    if (st.win_frame_ms.count > 0)
        soak_emit_jsonl(&st, ctrl, res, rt, rs_live_now_us());
    res->frame_ms = sample_buf_summarize(&st.all_frame_ms);
    res->gpu_ms = sample_buf_summarize(&st.all_gpu_ms);
    sample_buf_free(&st.all_frame_ms);
    sample_buf_free(&st.all_gpu_ms);
    sample_buf_free(&st.win_frame_ms);
    sample_buf_free(&st.win_gpu_ms);
}

static void bench_write_json_out(const char *json, size_t len,
                                 const char *report_path)
{
    fputs(json, stdout);
    if (report_path && report_path[0]) {
        FILE *rf = fopen(report_path, "wb");
        if (rf) {
            (void)fwrite(json, 1, len, rf);
            (void)fclose(rf);
        }
    }
}

static void bench_emit_report(const struct bench_series *b,
                              const struct bench_err_accounting *ea,
                              const struct bench_res_track *rt, int soak_secs,
                              const struct bench_soak_result *soak,
                              const char *report_path)
{
    int warm_off = b->count > 1 ? 1 : 0;
    int warm_n = b->count > 1 ? b->count - 1 : 1;
    struct rs_stat_summary w_comp = summarize(b->comp_ms + warm_off, warm_n);
    struct rs_stat_summary w_val = summarize(b->val_ms + warm_off, warm_n);
    struct rs_stat_summary w_act = summarize(b->act_ms + warm_off, warm_n);
    struct rs_stat_summary w_sub = summarize(b->submit_ms + warm_off, warm_n);
    struct rs_stat_summary w_gpu = summarize(b->gpu_ms + warm_off, warm_n);
    struct rs_stat_summary w_pres = summarize(b->present_ms + warm_off, warm_n);
    struct rs_stat_summary w_sts = summarize(b->sts_ms + warm_off, warm_n);
    struct rs_stat_summary w_stall = summarize(b->stall_ms + warm_off, warm_n);

    char json[8192];
    int jn = snprintf(
        json, sizeof(json),
        "{\n"
        "  \"schema\": \"zcl.rs_live_benchmark.v2\",\n"
        "  \"visible_window\": %s,\n"
        "  \"valid_reloads_requested\": %d,\n"
        "  \"valid_reloads_passed\": %d,\n"
        "  \"error_recovery_requested\": %d,\n"
        "  \"error_recovery_passed\": %d,\n"
        "  \"errors_injected\": %d,\n"
        "  \"errors_detected\": %d,\n"
        "  \"errors_recovered\": %d,\n"
        "  \"errors_timed_out\": %d,\n"
        "  \"unintended_world_resets\": %d,\n"
        "  \"stale_generation_activations\": %d,\n"
        "  \"duplicate_scoring_events\": %d,\n"
        "  \"scoring_checks_passed\": %d,\n"
        "  \"scoring_checks_total\": %d,\n"
        "  \"cold\": {\"compile_ms\": %.3f, \"validate_ms\": %.3f, \"activate_ms\": %.3f, \"render_submit_ms\": %.3f, \"gpu_complete_ms\": %.3f, \"present_ms\": %.3f, \"save_to_visible_present_ms\": %.3f, \"frame_stall_ms\": %.3f},\n"
        "  \"warm_compile_ms\": {\"p50\": %.3f, \"p95\": %.3f, \"p99\": %.3f, \"max\": %.3f},\n"
        "  \"warm_validate_ms\": {\"p50\": %.3f, \"p95\": %.3f, \"p99\": %.3f, \"max\": %.3f},\n"
        "  \"warm_activate_ms\": {\"p50\": %.3f, \"p95\": %.3f, \"p99\": %.3f, \"max\": %.3f},\n"
        "  \"warm_render_submit_ms\": {\"p50\": %.3f, \"p95\": %.3f, \"p99\": %.3f, \"max\": %.3f},\n"
        "  \"warm_gpu_complete_ms\": {\"p50\": %.3f, \"p95\": %.3f, \"p99\": %.3f, \"max\": %.3f},\n"
        "  \"warm_present_ms\": {\"p50\": %.3f, \"p95\": %.3f, \"p99\": %.3f, \"max\": %.3f},\n"
        "  \"warm_save_to_visible_present_ms\": {\"p50\": %.3f, \"p95\": %.3f, \"p99\": %.3f, \"max\": %.3f},\n"
        "  \"reload_frame_stall_ms\": {\"p50\": %.3f, \"p95\": %.3f, \"p99\": %.3f, \"max\": %.3f},\n"
        "  \"rss_mb\": {\"start\": %.2f, \"peak\": %.2f, \"end\": %.2f},\n"
        "  \"private_mb\": {\"start\": %.2f, \"peak\": %.2f, \"end\": %.2f},\n"
        "  \"vram_used_mb\": {\"start\": %.2f, \"peak\": %.2f, \"end\": %.2f},\n"
        "  \"threads\": {\"start\": %" PRIu32 ", \"peak\": %" PRIu32 ", \"end\": %" PRIu32 "},\n"
        "  \"handles\": {\"start\": %" PRIu32 ", \"peak\": %" PRIu32 ", \"end\": %" PRIu32 "},\n"
        "  \"soak_secs\": %d,\n"
        "  \"soak_frames\": %" PRIu64 ",\n"
        "  \"soak_reloads_ok\": %" PRIu64 ",\n"
        "  \"soak_errors_injected\": %" PRIu64 ",\n"
        "  \"soak_errors_detected\": %" PRIu64 ",\n"
        "  \"soak_errors_recovered\": %" PRIu64 ",\n"
        "  \"soak_errors_timed_out\": %" PRIu64 ",\n"
        "  \"soak_gen_monotonic_violations\": %" PRIu64 ",\n"
        "  \"soak_frame_ms\": {\"p50\": %.3f, \"p95\": %.3f, \"p99\": %.3f, \"max\": %.3f},\n"
        "  \"soak_gpu_ms\": {\"p50\": %.3f, \"p95\": %.3f, \"p99\": %.3f, \"max\": %.3f}\n"
        "}\n",
        b->visible_window ? "true" : "false",
        b->count, b->valid_passed, ea->errors_injected, ea->errors_recovered,
        ea->errors_injected, ea->errors_detected, ea->errors_recovered,
        ea->errors_timed_out,
        b->unintended_resets, b->stale_activations, b->duplicate_scores,
        b->scoring_checks_passed, b->scoring_checks_total,
        b->comp_ms[0], b->val_ms[0], b->act_ms[0], b->submit_ms[0],
        b->gpu_ms[0], b->present_ms[0], b->sts_ms[0], b->stall_ms[0],
        w_comp.p50, w_comp.p95, w_comp.p99, w_comp.max_v,
        w_val.p50, w_val.p95, w_val.p99, w_val.max_v,
        w_act.p50, w_act.p95, w_act.p99, w_act.max_v,
        w_sub.p50, w_sub.p95, w_sub.p99, w_sub.max_v,
        w_gpu.p50, w_gpu.p95, w_gpu.p99, w_gpu.max_v,
        w_pres.p50, w_pres.p95, w_pres.p99, w_pres.max_v,
        w_sts.p50, w_sts.p95, w_sts.p99, w_sts.max_v,
        w_stall.p50, w_stall.p95, w_stall.p99, w_stall.max_v,
        rt->rss_start_mb, rt->rss_peak_mb, rt->rss_end_mb,
        rt->private_start_mb, rt->private_peak_mb, rt->private_end_mb,
        rt->vram_start_mb, rt->vram_peak_mb, rt->vram_end_mb,
        rt->threads_start, rt->threads_peak, rt->threads_end,
        rt->handles_start, rt->handles_peak, rt->handles_end,
        soak_secs, soak->frames, soak->reloads_ok,
        soak->errors_injected, soak->errors_detected, soak->errors_recovered,
        soak->errors_timed_out, soak->gen_monotonic_violations,
        soak->frame_ms.p50, soak->frame_ms.p95, soak->frame_ms.p99,
        soak->frame_ms.max_v,
        soak->gpu_ms.p50, soak->gpu_ms.p95, soak->gpu_ms.p99,
        soak->gpu_ms.max_v);
    if (jn > 0 && (size_t)jn < sizeof(json))
        bench_write_json_out(json, (size_t)jn, report_path);
}

static struct rs_session *bench_alloc_probe(const struct rs_session *src,
                                            struct rs_live_ctrl *ctrl)
{
    struct rs_session *probe = (struct rs_session *)malloc(sizeof(*probe));
    if (!probe)
        return NULL;
    rs_sim_init(probe, src->duration_secs);
    rs_sim_start_ring_race(probe);
    probe->on_ring_crossed = bench_ring_crossed_cb;
    probe->on_ring_crossed_ctx = ctrl;
    return probe;
}

static bool bench_init_ctrl_named(struct rs_live_ctrl *ctrl,
                                  const struct rs_launch_opts *opts,
                                  const char *src_name)
{
    struct rs_launch_opts bench_opts = *opts;
    bench_opts.live_mode = true;
    bench_opts.live_bench_mode = false;
    char bench_src[RS_LIVE_PATH_CAP];
    const char *pub = opts->live_dir ? opts->live_dir : "build/live-redshift";
    if (snprintf(bench_src, sizeof(bench_src), "%s/%s", pub, src_name) >=
        (int)sizeof(bench_src))
        return false;
    (void)remove(bench_src);
    bench_opts.live_source = bench_src;
    if (!rs_live_ctrl_init(ctrl, &bench_opts) || !ctrl->metrics.compiler_ready) {
        fprintf(stderr, "Redshift Live Bench: compiler not ready (%s)\n",
                ctrl->compiler_path);
        rs_live_ctrl_shutdown(ctrl);
        return false;
    }
    return true;
}

static bool bench_err_accounting_ok(const struct bench_err_accounting *ea,
                                    int expected)
{
    return ea->errors_injected == expected &&
           ea->errors_timed_out == 0 &&
           ea->errors_detected == ea->errors_injected &&
           ea->errors_recovered == ea->errors_injected;
}

static bool bench_soak_passed(const struct bench_soak_result *soak)
{
    return soak->gen_monotonic_violations == 0 &&
           soak->errors_timed_out == 0 &&
           soak->errors_detected == soak->errors_injected &&
           soak->errors_recovered == soak->errors_injected;
}

static bool bench_suite_passed(const struct bench_series *b, int valid_iters,
                               int err_iters,
                               const struct bench_err_accounting *ea,
                               const struct bench_soak_result *soak)
{
    if (b->valid_passed != valid_iters || !bench_err_accounting_ok(ea, err_iters))
        return false;
    if (b->unintended_resets != 0 || b->stale_activations != 0)
        return false;
    if (b->duplicate_scores != 0 || b->scoring_checks_total <= 0)
        return false;
    if (b->scoring_checks_passed != b->scoring_checks_total)
        return false;
    return bench_soak_passed(soak);
}

bool rs_live_run_benchmark_suite(
    struct rs_session *s,
    const struct rs_launch_opts *opts,
    void (*render_cb)(void *ctx, const struct rs_session *s,
                      struct rs_bench_frame_timing *timing_out),
    void *render_ctx)
{
    int valid_iters = opts->live_bench_reloads > 0 ? opts->live_bench_reloads : 1000;
    int err_iters = opts->live_bench_errors > 0 ? opts->live_bench_errors : 100;
    int soak_secs = opts->live_bench_soak_secs > 0 ? opts->live_bench_soak_secs : 0;

    struct rs_live_ctrl ctrl;
    if (!bench_init_ctrl_named(&ctrl, opts, "bench_flight_rules.c"))
        return false;

    struct bench_series b;
    struct rs_session *probe = bench_alloc_probe(s, &ctrl);
    if (!bench_alloc(&b, valid_iters) || !probe) {
        free(probe);
        bench_free(&b);
        rs_live_ctrl_shutdown(&ctrl);
        return false;
    }

    void (*prev_ring_cb)(struct rs_session *, int, float, float, void *) =
        s->on_ring_crossed;
    void *prev_ring_ctx = s->on_ring_crossed_ctx;
    s->on_ring_crossed = bench_ring_crossed_cb;
    s->on_ring_crossed_ctx = &ctrl;

    struct bench_ring_probe rp = {.sess = probe};
    struct bench_res_track rt;
    rs_sim_start_auto_race(s);
    res_track_init(&rt);

    bench_run_valid_reloads(&ctrl, s, &rp, &b, &rt, render_cb, render_ctx);
    struct bench_err_accounting ea;
    bench_run_errors(&ctrl, s, err_iters, valid_iters + 10, &rt, render_cb,
                     render_ctx, &ea);
    struct bench_soak_result soak;
    bench_run_soak(&ctrl, s, &rp, &b, &rt, soak_secs,
                   valid_iters + err_iters + 20, render_cb, render_ctx, &soak);
    res_track_sample(&rt, NULL);

    bench_emit_report(&b, &ea, &rt, soak_secs, &soak, opts->report_path);

    s->on_ring_crossed = prev_ring_cb;
    s->on_ring_crossed_ctx = prev_ring_ctx;

    bool ok = bench_suite_passed(&b, valid_iters, err_iters, &ea, &soak);
    free(probe);
    bench_free(&b);
    rs_live_ctrl_shutdown(&ctrl);
    return ok;
}

/* ============================================================================
 * Combined Interactive Stress Harness (schema: zcl.rs_combined_stress.v1)
 * ============================================================================ */

struct rs_combined_report {
    bool visible_window;
    bool audio_ok;
    uint64_t audio_frames_start;
    uint64_t audio_frames_end;
    int audio_phase_checks_passed;
    int audio_phase_checks_total;
    int audio_monotonic_failures;

    bool look_ok;
    int look_valid_reloads;
    int look_error_rollbacks;
    int look_recoveries;
    uint64_t look_gen_end;

    bool c23_ok;
    int c23_valid_requested;
    int c23_valid_passed;
    struct bench_err_accounting c23_err;
    int c23_scoring_passed;
    int c23_scoring_total;
    int c23_unintended_resets;
    int c23_stale_activations;
    struct rs_stat_summary c23_compile_ms;
    struct rs_stat_summary c23_sts_ms;
    struct rs_stat_summary c23_stall_ms;

    bool glb_ok;
    int glb_swaps_passed;
    int glb_swaps_total;
    int glb_state_resets;

    bool takeover_ok;
    bool takeover_90s_ok;
    bool takeover_600s_ok;
    bool takeover_1800s_ok;

    struct bench_res_track res;
    bool all_passed;
};

struct comb_ctx {
    const struct rs_combined_hooks *hooks;
    void *user_ctx;
    struct rs_session *sess;
    struct rs_combined_report *rep;
    uint64_t last_audio_frames;
    uint64_t prev_phase_audio_frames;
};

static void comb_sample_audio(struct comb_ctx *cc)
{
    if (!cc->hooks || !cc->hooks->audio_healthy_cb)
        return;
    uint64_t frames = 0;
    bool ok = cc->hooks->audio_healthy_cb(cc->user_ctx, &frames);
    if (!ok || frames < cc->last_audio_frames)
        cc->rep->audio_monotonic_failures++;
    if (frames > cc->last_audio_frames)
        cc->last_audio_frames = frames;
    cc->rep->audio_frames_end = cc->last_audio_frames;
}

static void comb_render_adapter(void *adapter_ctx,
                                const struct rs_session *unused_s,
                                struct rs_bench_frame_timing *ft)
{
    (void)unused_s;
    struct comb_ctx *cc = (struct comb_ctx *)adapter_ctx;
    if (cc->hooks && cc->hooks->render_frame_cb)
        cc->hooks->render_frame_cb(cc->user_ctx, cc->sess, ft);
    if (ft && ft->visible_window)
        cc->rep->visible_window = true;
    if (ft)
        res_track_update_vram(&cc->rep->res, ft->vram_used_mb);
    comb_sample_audio(cc);
}

static void comb_render_one(struct comb_ctx *cc)
{
    struct rs_bench_frame_timing ft;
    bench_call_render(comb_render_adapter, cc, cc->sess, &ft);
}

static bool comb_check_audio_advance(struct comb_ctx *cc)
{
    cc->rep->audio_phase_checks_total++;
    if (!cc->hooks || !cc->hooks->audio_healthy_cb)
        return false;
    uint64_t deadline = rs_live_now_us() + 250000ull;
    uint64_t frames = 0;
    bool ok = false;
    do {
        comb_render_one(cc);
        bench_keep_flying(cc->sess);
        ok = cc->hooks->audio_healthy_cb(cc->user_ctx, &frames);
    } while (ok && frames <= cc->prev_phase_audio_frames &&
             rs_live_now_us() < deadline);
    if (!ok || frames <= cc->prev_phase_audio_frames)
        return false;
    if (frames < cc->last_audio_frames) {
        cc->rep->audio_monotonic_failures++;
        return false;
    }
    cc->last_audio_frames = frames;
    cc->prev_phase_audio_frames = frames;
    cc->rep->audio_frames_end = frames;
    cc->rep->audio_phase_checks_passed++;
    return true;
}

static bool comb_init_audio_baseline(struct comb_ctx *cc)
{
    if (!cc->hooks || !cc->hooks->audio_healthy_cb)
        return false;
    uint64_t deadline = rs_live_now_us() + 400000ull;
    uint64_t frames = 0;
    bool ok = false;
    for (int i = 0; i < 12; ++i) {
        comb_render_one(cc);
        bench_keep_flying(cc->sess);
    }
    do {
        comb_render_one(cc);
        bench_keep_flying(cc->sess);
        ok = cc->hooks->audio_healthy_cb(cc->user_ctx, &frames);
    } while (ok && frames == 0 && rs_live_now_us() < deadline);
    if (!ok || frames == 0)
        return false;
    cc->last_audio_frames = frames;
    cc->prev_phase_audio_frames = frames;
    cc->rep->audio_frames_start = frames;
    cc->rep->audio_frames_end = frames;
    return true;
}

static char *comb_read_text_file(const char *path, size_t *len_out)
{
    *len_out = 0;
    if (!path || !path[0])
        return NULL;
    FILE *f = fopen(path, "rb");
    if (!f)
        return NULL;
    if (fseek(f, 0, SEEK_END) != 0) {
        (void)fclose(f);
        return NULL;
    }
    long sz = ftell(f);
    if (sz <= 0 || sz > 262144L || fseek(f, 0, SEEK_SET) != 0) {
        (void)fclose(f);
        return NULL;
    }
    char *buf = (char *)malloc((size_t)sz + 1u);
    if (!buf) {
        (void)fclose(f);
        return NULL;
    }
    size_t got = fread(buf, 1u, (size_t)sz, f);
    bool ok = fclose(f) == 0 && got == (size_t)sz;
    if (!ok) {
        free(buf);
        return NULL;
    }
    buf[got] = '\0';
    *len_out = got;
    return buf;
}

static const char *comb_resolve_look_path(const struct rs_combined_hooks *hooks,
                                          const struct rs_launch_opts *opts)
{
    if (hooks && hooks->look_glsl_path && hooks->look_glsl_path[0])
        return hooks->look_glsl_path;
    if (opts && opts->live_look_glsl && opts->live_look_glsl[0])
        return opts->live_look_glsl;
    static const char *const k_paths[] = {
        "apps/skycombat/examples/live/world_look.glsl",
        "examples/live/world_look.glsl",
    };
    for (size_t i = 0; i < sizeof(k_paths) / sizeof(k_paths[0]); ++i) {
        FILE *f = fopen(k_paths[i], "rb");
        if (f) {
            (void)fclose(f);
            return k_paths[i];
        }
    }
    return NULL;
}

static bool comb_poll_look_expect(struct comb_ctx *cc, bool want_swap,
                                  uint64_t *gen_out, bool *err_out)
{
    uint64_t deadline = rs_live_now_us() + 2000000ull;
    uint64_t gen = 0;
    bool err = false;
    for (int f = 0; f < 30 && rs_live_now_us() < deadline; ++f) {
        bool swapped = cc->hooks->poll_look_cb(cc->user_ctx, &gen, &err);
        comb_render_one(cc);
        bench_keep_flying(cc->sess);
        *gen_out = gen;
        *err_out = err;
        if (want_swap && swapped && !err)
            return true;
        if (!want_swap && !swapped && err)
            return true;
    }
    return false;
}

static bool comb_glsl_apply_and_check(struct comb_ctx *cc,
                                      const char *look_path, const char *src,
                                      size_t len, bool want_swap,
                                      uint64_t prev_gen, uint64_t *gen_out)
{
    bool err = false;
    if (!rs_live_write_file_atomic(look_path, src, len))
        return false;
    if (!comb_poll_look_expect(cc, want_swap, gen_out, &err))
        return false;
    return want_swap ? (*gen_out > prev_gen) : (*gen_out == prev_gen);
}

static bool comb_run_glsl_phase(struct comb_ctx *cc,
                                const struct rs_launch_opts *opts)
{
    static const char k_golden_royal[] =
        "void rs_live_look_sky(inout vec3 sunColor, inout vec3 skyZenith,\n"
        "                      inout vec3 skyHorizon, inout float cloudDensity,\n"
        "                      inout float cloudShadowStrength, float timeSec)\n"
        "{\n"
        "    sunColor = vec3(1.38, 0.72, 0.34);\n"
        "    skyZenith = vec3(0.06, 0.12, 0.36);\n"
        "    skyHorizon = vec3(1.10, 0.56, 0.28);\n"
        "    cloudDensity = 1.15;\n"
        "    cloudShadowStrength = 0.48;\n"
        "    if (timeSec < -1.0) { sunColor = vec3(1.0); }\n"
        "}\n"
        "void rs_live_look_material(int matClass, inout vec3 albedo,\n"
        "                           inout float metallic, inout float roughness,\n"
        "                           inout vec3 sunTint, float timeSec)\n"
        "{\n"
        "    if (matClass == 0) {\n"
        "        albedo = vec3(0.06, 0.22, 0.72);\n"
        "        metallic = 0.65;\n"
        "        roughness = 0.18;\n"
        "    }\n"
        "    sunTint *= vec3(1.05, 0.96, 0.88);\n"
        "    if (timeSec < -1.0) { sunTint = vec3(1.0); }\n"
        "}\n";
    static const char k_glsl_broken[] =
        "void rs_live_look_sky(inout vec3 sunColor, inout vec3 skyZenith,\n"
        "                      inout vec3 skyHorizon, inout float cloudDensity,\n"
        "                      inout float cloudShadowStrength, float timeSec)\n"
        "{\n"
        "    sunColor = intentional_glsl_syntax_error_missing_semicolon\n"
        "}\n";
    static const char k_glsl_recover[] =
        "void rs_live_look_sky(inout vec3 sunColor, inout vec3 skyZenith,\n"
        "                      inout vec3 skyHorizon, inout float cloudDensity,\n"
        "                      inout float cloudShadowStrength, float timeSec)\n"
        "{\n"
        "    sunColor = vec3(1.06, 1.08, 1.16);\n"
        "    skyZenith = vec3(0.02, 0.13, 0.50);\n"
        "    skyHorizon = vec3(0.52, 0.74, 0.94);\n"
        "    cloudDensity = 0.85;\n"
        "    cloudShadowStrength = 0.36;\n"
        "    if (timeSec < -1.0) { sunColor = vec3(1.0); }\n"
        "}\n"
        "void rs_live_look_material(int matClass, inout vec3 albedo,\n"
        "                           inout float metallic, inout float roughness,\n"
        "                           inout vec3 sunTint, float timeSec)\n"
        "{\n"
        "    if (matClass == 0) { albedo *= vec3(1.0); }\n"
        "    metallic *= 1.0; roughness *= 1.0; sunTint *= vec3(1.0);\n"
        "    if (timeSec < -1.0) { sunTint = vec3(1.0); }\n"
        "}\n";

    if (!cc->hooks || !cc->hooks->poll_look_cb)
        return false;
    const char *look_path = comb_resolve_look_path(cc->hooks, opts);
    if (!look_path)
        return false;

    size_t orig_len = 0;
    char *orig_buf = comb_read_text_file(look_path, &orig_len);
    uint64_t gen0 = 0, gen1 = 0, gen_err = 0, gen2 = 0;
    bool err = false;
    (void)cc->hooks->poll_look_cb(cc->user_ctx, &gen0, &err);

    bool ok1 = comb_glsl_apply_and_check(cc, look_path, k_golden_royal,
                                         sizeof(k_golden_royal) - 1u, true,
                                         gen0, &gen1);
    if (ok1)
        cc->rep->look_valid_reloads++;
    bool ok2 = ok1 && comb_glsl_apply_and_check(cc, look_path, k_glsl_broken,
                                                sizeof(k_glsl_broken) - 1u,
                                                false, gen1, &gen_err);
    if (ok2)
        cc->rep->look_error_rollbacks++;
    bool ok3 = ok2 && comb_glsl_apply_and_check(cc, look_path, k_glsl_recover,
                                                sizeof(k_glsl_recover) - 1u,
                                                true, gen1, &gen2);
    if (ok3)
        cc->rep->look_recoveries++;

    if (orig_buf && orig_len > 0) {
        (void)rs_live_write_file_atomic(look_path, orig_buf, orig_len);
        uint64_t gen_rest = 0;
        (void)cc->hooks->poll_look_cb(cc->user_ctx, &gen_rest, &err);
        if (gen_rest > gen2)
            gen2 = gen_rest;
    }
    free(orig_buf);
    cc->rep->look_gen_end = gen2;
    return ok1 && ok2 && ok3;
}

static bool comb_run_c23_phase(struct comb_ctx *cc,
                               const struct rs_launch_opts *opts)
{
    enum { COMB_C23_VALID = 25, COMB_C23_ERRORS = 10 };
    struct rs_live_ctrl ctrl;
    if (!bench_init_ctrl_named(&ctrl, opts, "combined_flight_rules.c"))
        return false;

    struct bench_series b;
    struct rs_session *probe = bench_alloc_probe(cc->sess, &ctrl);
    if (!bench_alloc(&b, COMB_C23_VALID) || !probe) {
        free(probe);
        bench_free(&b);
        rs_live_ctrl_shutdown(&ctrl);
        return false;
    }

    void (*prev_cb)(struct rs_session *, int, float, float, void *) =
        cc->sess->on_ring_crossed;
    void *prev_ctx = cc->sess->on_ring_crossed_ctx;
    cc->sess->on_ring_crossed = bench_ring_crossed_cb;
    cc->sess->on_ring_crossed_ctx = &ctrl;

    struct bench_ring_probe rp = {.sess = probe};
    bench_run_valid_reloads(&ctrl, cc->sess, &rp, &b, &cc->rep->res,
                            comb_render_adapter, cc);
    bench_run_errors(&ctrl, cc->sess, COMB_C23_ERRORS, COMB_C23_VALID + 10,
                     &cc->rep->res, comb_render_adapter, cc, &cc->rep->c23_err);

    cc->sess->on_ring_crossed = prev_cb;
    cc->sess->on_ring_crossed_ctx = prev_ctx;

    int warm_off = b.count > 1 ? 1 : 0;
    int warm_n = b.count > 1 ? b.count - 1 : 1;
    cc->rep->c23_valid_requested = COMB_C23_VALID;
    cc->rep->c23_valid_passed = b.valid_passed;
    cc->rep->c23_scoring_passed = b.scoring_checks_passed;
    cc->rep->c23_scoring_total = b.scoring_checks_total;
    cc->rep->c23_unintended_resets = b.unintended_resets;
    cc->rep->c23_stale_activations = b.stale_activations;
    cc->rep->c23_compile_ms = summarize(b.comp_ms + warm_off, warm_n);
    cc->rep->c23_sts_ms = summarize(b.sts_ms + warm_off, warm_n);
    cc->rep->c23_stall_ms = summarize(b.stall_ms + warm_off, warm_n);

    bool ok = b.valid_passed == COMB_C23_VALID &&
              bench_err_accounting_ok(&cc->rep->c23_err, COMB_C23_ERRORS) &&
              b.unintended_resets == 0 && b.stale_activations == 0 &&
              b.duplicate_scores == 0 && b.scoring_checks_total >= 4 &&
              b.scoring_checks_passed == b.scoring_checks_total;

    free(probe);
    bench_free(&b);
    rs_live_ctrl_shutdown(&ctrl);
    return ok;
}

static bool comb_glb_one_swap(struct comb_ctx *cc, bool use_rival,
                              const char *prev_name, char name_out[128])
{
    struct rs_vec3 pos0 = cc->sess->pilot.pos;
    int score0 = cc->sess->score;
    int tick0 = cc->sess->tick;
    name_out[0] = '\0';
    bool ok = cc->hooks->swap_glb_cb(cc->user_ctx, use_rival, name_out, 128u);
    for (int f = 0; f < 8; ++f) {
        comb_render_one(cc);
        bench_keep_flying(cc->sess);
    }
    bool state_ok = cc->sess->score >= score0 && cc->sess->tick > tick0 &&
                    !cc->sess->failed && !cc->sess->completed &&
                    rs_v3_len(rs_v3_sub(cc->sess->pilot.pos, pos0)) < 500.0f;
    if (!state_ok)
        cc->rep->glb_state_resets++;
    bool name_ok =
        name_out[0] != '\0' && (!prev_name[0] || strcmp(name_out, prev_name) != 0);
    return ok && state_ok && name_ok;
}

static bool comb_run_glb_phase(struct comb_ctx *cc)
{
    if (!cc->hooks || !cc->hooks->swap_glb_cb)
        return false;
    static const bool k_seq[4] = {true, false, true, false};
    char prev_name[128] = {0};
    cc->rep->glb_swaps_total = 4;
    for (int i = 0; i < 4; ++i) {
        char name[128];
        if (comb_glb_one_swap(cc, k_seq[i], prev_name, name))
            cc->rep->glb_swaps_passed++;
        snprintf(prev_name, sizeof(prev_name), "%s", name);
    }
    return cc->rep->glb_swaps_passed == cc->rep->glb_swaps_total &&
           cc->rep->glb_state_resets == 0;
}

static void comb_step_through_ring_live(struct rs_session *s, int ring_idx,
                                        int max_substeps)
{
    float pitch_cmd = s->pilot.flight / 0.56f;
    if (pitch_cmd > 1.0f)
        pitch_cmd = 1.0f;
    if (pitch_cmd < -1.0f)
        pitch_cmd = -1.0f;
    for (int st = 0; st < max_substeps; ++st) {
        rs_sim_step_substep(s, 0.0f, pitch_cmd, 0.72f);
        if (s->rings[ring_idx].cleared)
            break;
    }
}

static bool comb_fast_forward_to(struct comb_ctx *cc, int target_secs)
{
    struct rs_session *s = cc->sess;
    if (!s->auto_ring_race)
        rs_sim_toggle_autopilot(s);
    int target_tick = target_secs * RS_SIM_HZ;
    int steps = 0;
    while (s->tick < target_tick) {
        rs_sim_step_frame(s, 0.0f, 0.0f, 0.72f);
        if (s->failed || s->completed)
            return false;
        if ((++steps % 1800) == 0)
            comb_render_one(cc);
    }
    comb_render_one(cc);
    return true;
}

static bool comb_test_manual_controls(struct comb_ctx *cc)
{
    struct rs_session *s = cc->sess;
    float roll0 = s->pilot.roll;
    float flight0 = s->pilot.flight;
    float speed0 = s->pilot.speed;
    int tick0 = s->tick;
    s->boost_charge = 1.0f;
    rs_sim_set_boost(s, true);
    for (int f = 0; f < 20; ++f) {
        rs_sim_step_frame(s, 0.55f, 0.25f, 1.0f);
        if ((f % 4) == 0)
            comb_render_one(cc);
    }
    bool moved = fabsf(s->pilot.roll - roll0) > 0.05f ||
                 fabsf(s->pilot.flight - flight0) > 0.02f;
    bool boosted = s->boosting || s->pilot.speed > speed0 + 0.2f;
    rs_sim_set_boost(s, false);
    return !s->completed && !s->failed && s->tick > tick0 && moved && boosted;
}

static bool comb_test_manual_ring_and_resume(struct comb_ctx *cc)
{
    struct rs_session *s = cc->sess;
    int ring_idx = 2;
    int score0 = s->score;
    s->rings[ring_idx].cleared = false;
    s->next_ring = ring_idx;
    bench_place_before_ring(s, ring_idx, 0.15f);
    comb_step_through_ring_live(s, ring_idx, 6);
    bool scored = s->rings[ring_idx].cleared && s->score > score0 && !s->completed;

    rs_sim_toggle_autopilot(s);
    for (int f = 0; f < 10; ++f) {
        rs_sim_step_frame(s, 0.0f, 0.0f, 0.72f);
        if ((f % 5) == 0)
            comb_render_one(cc);
    }
    return scored && s->auto_ring_race && !s->manual && !s->completed && !s->failed;
}

static bool comb_verify_takeover_at(struct comb_ctx *cc, int target_secs)
{
    struct rs_session *s = cc->sess;
    if (!comb_fast_forward_to(cc, target_secs))
        return false;
    rs_sim_toggle_autopilot(s);
    if (!s->manual || s->auto_ring_race || s->completed)
        return false;
    if (!comb_test_manual_controls(cc))
        return false;
    return comb_test_manual_ring_and_resume(cc);
}

static bool comb_run_takeover_phase(struct comb_ctx *cc)
{
    cc->rep->takeover_90s_ok = comb_verify_takeover_at(cc, 90);
    cc->rep->takeover_600s_ok = comb_verify_takeover_at(cc, 600);
    cc->rep->takeover_1800s_ok = comb_verify_takeover_at(cc, 1800);
    return cc->rep->takeover_90s_ok && cc->rep->takeover_600s_ok &&
           cc->rep->takeover_1800s_ok;
}

static void comb_emit_report(const struct rs_combined_report *r,
                             const char *report_path)
{
    char json[8192];
    int jn = snprintf(
        json, sizeof(json),
        "{\n"
        "  \"schema\": \"zcl.rs_combined_stress.v1\",\n"
        "  \"all_passed\": %s,\n"
        "  \"visible_window\": %s,\n"
        "  \"audio\": {\"ok\": %s, \"frames_start\": %" PRIu64
        ", \"frames_end\": %" PRIu64
        ", \"phase_checks_passed\": %d, \"phase_checks_total\": %d"
        ", \"monotonic_failures\": %d},\n"
        "  \"glsl_look\": {\"ok\": %s, \"valid_reloads\": %d"
        ", \"error_rollbacks\": %d, \"recoveries\": %d, \"gen_end\": %" PRIu64 "},\n"
        "  \"c23_live\": {\"ok\": %s, \"valid_requested\": %d, \"valid_passed\": %d"
        ", \"errors_injected\": %d, \"errors_detected\": %d"
        ", \"errors_recovered\": %d, \"errors_timed_out\": %d"
        ", \"scoring_checks_passed\": %d, \"scoring_checks_total\": %d"
        ", \"unintended_resets\": %d, \"stale_activations\": %d"
        ", \"warm_compile_ms\": {\"p50\": %.3f, \"p95\": %.3f, \"max\": %.3f}"
        ", \"warm_save_to_visible_ms\": {\"p50\": %.3f, \"p95\": %.3f, \"max\": %.3f}"
        ", \"reload_stall_ms\": {\"p50\": %.3f, \"p95\": %.3f, \"p99\": %.3f, \"max\": %.3f}},\n"
        "  \"glb_swap\": {\"ok\": %s, \"swaps_passed\": %d, \"swaps_total\": %d"
        ", \"state_resets\": %d},\n"
        "  \"manual_takeover\": {\"ok\": %s, \"at_90s\": %s, \"at_600s\": %s, \"at_1800s\": %s},\n"
        "  \"rss_mb\": {\"start\": %.2f, \"peak\": %.2f, \"end\": %.2f},\n"
        "  \"private_mb\": {\"start\": %.2f, \"peak\": %.2f, \"end\": %.2f},\n"
        "  \"vram_used_mb\": {\"start\": %.2f, \"peak\": %.2f, \"end\": %.2f},\n"
        "  \"threads\": {\"start\": %" PRIu32 ", \"peak\": %" PRIu32 ", \"end\": %" PRIu32 "},\n"
        "  \"handles\": {\"start\": %" PRIu32 ", \"peak\": %" PRIu32 ", \"end\": %" PRIu32 "}\n"
        "}\n",
        r->all_passed ? "true" : "false",
        r->visible_window ? "true" : "false",
        r->audio_ok ? "true" : "false",
        r->audio_frames_start, r->audio_frames_end,
        r->audio_phase_checks_passed, r->audio_phase_checks_total,
        r->audio_monotonic_failures,
        r->look_ok ? "true" : "false",
        r->look_valid_reloads, r->look_error_rollbacks, r->look_recoveries,
        r->look_gen_end,
        r->c23_ok ? "true" : "false",
        r->c23_valid_requested, r->c23_valid_passed,
        r->c23_err.errors_injected, r->c23_err.errors_detected,
        r->c23_err.errors_recovered, r->c23_err.errors_timed_out,
        r->c23_scoring_passed, r->c23_scoring_total,
        r->c23_unintended_resets, r->c23_stale_activations,
        r->c23_compile_ms.p50, r->c23_compile_ms.p95, r->c23_compile_ms.max_v,
        r->c23_sts_ms.p50, r->c23_sts_ms.p95, r->c23_sts_ms.max_v,
        r->c23_stall_ms.p50, r->c23_stall_ms.p95, r->c23_stall_ms.p99,
        r->c23_stall_ms.max_v,
        r->glb_ok ? "true" : "false",
        r->glb_swaps_passed, r->glb_swaps_total, r->glb_state_resets,
        r->takeover_ok ? "true" : "false",
        r->takeover_90s_ok ? "true" : "false",
        r->takeover_600s_ok ? "true" : "false",
        r->takeover_1800s_ok ? "true" : "false",
        r->res.rss_start_mb, r->res.rss_peak_mb, r->res.rss_end_mb,
        r->res.private_start_mb, r->res.private_peak_mb, r->res.private_end_mb,
        r->res.vram_start_mb, r->res.vram_peak_mb, r->res.vram_end_mb,
        r->res.threads_start, r->res.threads_peak, r->res.threads_end,
        r->res.handles_start, r->res.handles_peak, r->res.handles_end);
    if (jn > 0 && (size_t)jn < sizeof(json))
        bench_write_json_out(json, (size_t)jn, report_path);
}

bool rs_live_run_combined_stress(struct rs_session *s,
                                 const struct rs_launch_opts *opts,
                                 const struct rs_combined_hooks *hooks,
                                 void *ctx)
{
    if (!s || !opts || !hooks)
        return false;

    struct rs_combined_report rep;
    memset(&rep, 0, sizeof(rep));
    res_track_init(&rep.res);
    rs_sim_start_auto_race(s);

    struct comb_ctx cc = {
        .hooks = hooks,
        .user_ctx = ctx,
        .sess = s,
        .rep = &rep,
    };

    bool audio_ok = comb_init_audio_baseline(&cc);

    rep.look_ok = comb_run_glsl_phase(&cc, opts);
    audio_ok = comb_check_audio_advance(&cc) && audio_ok;

    rep.c23_ok = comb_run_c23_phase(&cc, opts);
    audio_ok = comb_check_audio_advance(&cc) && audio_ok;

    rep.glb_ok = comb_run_glb_phase(&cc);
    audio_ok = comb_check_audio_advance(&cc) && audio_ok;

    rep.takeover_ok = comb_run_takeover_phase(&cc);
    audio_ok = comb_check_audio_advance(&cc) && audio_ok;

    rep.audio_ok = audio_ok && rep.audio_monotonic_failures == 0 &&
                   rep.audio_frames_end > rep.audio_frames_start;
    rep.all_passed = rep.audio_ok && rep.look_ok && rep.c23_ok &&
                     rep.glb_ok && rep.takeover_ok;

    res_track_sample(&rep.res, NULL);
    comb_emit_report(&rep, opts->report_path);
    return rep.all_passed;
}
