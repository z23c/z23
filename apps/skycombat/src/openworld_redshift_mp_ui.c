/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
/* Purpose: Sky War 256 HUD, 3D-projected IFF nameplates, scoreboard overlay, and companion drone command bar. */
#include "sky_combat/openworld_redshift_mp.h"
#include "sky_combat/openworld_redshift_font.h"
#include "raylib.h"

#include <math.h>
#include <stdio.h>
#include <string.h>

enum {
    MP_UI_MAX_IFF = 24,
    MP_UI_MAX_FEED = 5,
    MP_UI_TOP_N = 10,
};

struct iff_cand {
    int slot;
    float sx;
    float sy;
    float dist_m;
};

struct score_row {
    int slot;
    int32_t score;
    uint16_t kills;
};

static Color glass_bg(unsigned char alpha)
{
    return (Color){10, 14, 22, alpha};
}

static Color red_accent(void)
{
    return (Color){248, 88, 76, 255};
}

static Color blue_accent(void)
{
    return (Color){76, 198, 255, 255};
}

static Color friendly_col(void)
{
    return (Color){68, 238, 194, 255};
}

static Color enemy_col(void)
{
    return (Color){255, 94, 68, 255};
}

static Color gold_col(void)
{
    return (Color){255, 214, 86, 255};
}

static float clampf(float v, float lo, float hi)
{
    if (v < lo)
        return lo;
    if (v > hi)
        return hi;
    return v;
}

static uint8_t local_team_of(const struct rs_mp_client *c)
{
    if (c->local_slot < RS_MP_MAX_PLAYERS && c->players[c->local_slot].occupied)
        return c->players[c->local_slot].team;
    return c->preferred_team;
}

static uint8_t local_cell_of(const struct rs_mp_client *c)
{
    if (c->local_slot < RS_MP_MAX_PLAYERS && c->players[c->local_slot].occupied)
        return c->players[c->local_slot].cell_id;
    return 0;
}

static bool project_world(const float vp[16], struct rs_vec3 p,
                          int width, int height, float *sx_out, float *sy_out)
{
    float cx = vp[0] * p.x + vp[4] * p.y + vp[8] * p.z + vp[12];
    float cy = vp[1] * p.x + vp[5] * p.y + vp[9] * p.z + vp[13];
    float cz = vp[2] * p.x + vp[6] * p.y + vp[10] * p.z + vp[14];
    float cw = vp[3] * p.x + vp[7] * p.y + vp[11] * p.z + vp[15];
    if (cw <= 0.05f)
        return false;
    float inv_w = 1.0f / cw;
    float nx = cx * inv_w;
    float ny = cy * inv_w;
    float nz = cz * inv_w;
    if (nx < -1.0f || nx > 1.0f || ny < -1.0f || ny > 1.0f)
        return false;
    if (nz < -1.0f || nz > 1.0f)
        return false;
    *sx_out = (nx * 0.5f + 0.5f) * (float)width;
    *sy_out = (0.5f - ny * 0.5f) * (float)height;
    return true;
}

static void insert_iff_cand(struct iff_cand out[MP_UI_MAX_IFF], int *count,
                            struct iff_cand item)
{
    int n = *count;
    if (n == MP_UI_MAX_IFF && item.dist_m >= out[n - 1].dist_m)
        return;
    int pos = n < MP_UI_MAX_IFF ? n : MP_UI_MAX_IFF - 1;
    while (pos > 0 && item.dist_m < out[pos - 1].dist_m) {
        out[pos] = out[pos - 1];
        --pos;
    }
    out[pos] = item;
    if (n < MP_UI_MAX_IFF)
        *count = n + 1;
}

static int collect_iff_cands(const struct rs_mp_client *c, const float vp[16],
                             struct rs_vec3 cam_pos, int width, int height,
                             struct iff_cand out[MP_UI_MAX_IFF])
{
    int count = 0;
    for (int i = 0; i < RS_MP_MAX_PLAYERS; ++i) {
        const struct rs_mp_player *p = &c->players[i];
        if (!p->occupied || !(p->flags & RS_MP_PF_ALIVE))
            continue;
        if (c->spec_mode == RS_MP_SPEC_NONE && i == (int)c->local_slot)
            continue;
        float dx = p->pos.x - cam_pos.x;
        float dy = p->pos.y - cam_pos.y;
        float dz = p->pos.z - cam_pos.z;
        float dist_sq = dx * dx + dy * dy + dz * dz;
        if (dist_sq < 4.0f || dist_sq > 900.0f * 900.0f)
            continue;
        float sx = 0.0f;
        float sy = 0.0f;
        if (!project_world(vp, p->pos, width, height, &sx, &sy))
            continue;
        insert_iff_cand(out, &count, (struct iff_cand){i, sx, sy, sqrtf(dist_sq)});
    }
    return count;
}

static void draw_diamond(float sx, float sy, float r, float thick, Color col)
{
    Vector2 top = {sx, sy - r};
    Vector2 right = {sx + r, sy};
    Vector2 bot = {sx, sy + r};
    Vector2 left = {sx - r, sy};
    DrawLineEx(top, right, thick, col);
    DrawLineEx(right, bot, thick, col);
    DrawLineEx(bot, left, thick, col);
    DrawLineEx(left, top, thick, col);
}

static void draw_enemy_hp_bar(float sx, float sy, float r, uint8_t hp, float alpha)
{
    float bw = 38.0f;
    float bh = 4.0f;
    float bx = sx - bw * 0.5f;
    float by = sy + r + 4.0f;
    float frac = clampf((float)hp / 100.0f, 0.0f, 1.0f);
    DrawRectangleRounded((Rectangle){bx, by, bw, bh}, 0.45f, 4,
                         Fade((Color){12, 16, 24, 210}, alpha));
    if (frac > 0.01f) {
        Color fill = hp > 45 ? enemy_col() : gold_col();
        DrawRectangleRounded((Rectangle){bx, by, bw * frac, bh}, 0.45f, 4,
                             Fade(fill, alpha));
    }
}

static void draw_iff_item(const struct rs_mp_player *p, const struct iff_cand *it,
                          bool friendly, float sz)
{
    float alpha = clampf(1.08f - (it->dist_m / 900.0f) * 0.48f, 0.48f, 0.96f);
    float r = clampf(8.0f - (it->dist_m / 900.0f) * 2.6f, 5.2f, 8.0f);
    Color col = Fade(friendly ? friendly_col() : enemy_col(), alpha);
    const char *name = p->callsign[0] ? p->callsign : "PILOT";
    char label[48];
    if (friendly)
        snprintf(label, sizeof(label), "%s", name);
    else
        snprintf(label, sizeof(label), "%s  %dm", name, (int)(it->dist_m + 0.5f));
    draw_diamond(it->sx, it->sy, r + 1.0f, 2.2f, Fade(BLACK, alpha * 0.55f));
    draw_diamond(it->sx, it->sy, r, 1.6f, col);
    float fsz = sz * 0.72f;
    float tw = rs_ui_measure_text(label, fsz, !friendly);
    rs_ui_draw_text_shadow(label, it->sx - tw * 0.5f, it->sy - r - fsz - 3.0f,
                           fsz, col, !friendly);
    if (!friendly)
        draw_enemy_hp_bar(it->sx, it->sy, r, p->hp, alpha);
}

static void draw_iff_markers(int width, int height, const struct rs_mp_client *c,
                             const float view_proj[16], struct rs_vec3 cam_pos,
                             float sz)
{
    if (!view_proj)
        return;
    struct iff_cand cands[MP_UI_MAX_IFF];
    int count = collect_iff_cands(c, view_proj, cam_pos, width, height, cands);
    uint8_t my_team = local_team_of(c);
    for (int i = count - 1; i >= 0; --i) {
        const struct rs_mp_player *p = &c->players[cands[i].slot];
        draw_iff_item(p, &cands[i], p->team == my_team, sz);
    }
}

static void format_match_clock(const struct rs_mp_world_env *env, char *out, size_t cap)
{
    uint32_t dur = env->match_duration_ticks > 0
                       ? env->match_duration_ticks
                       : (uint32_t)(RS_MP_MATCH_SECS * RS_MP_SIM_HZ);
    uint32_t rem_ticks = env->match_tick < dur ? dur - env->match_tick : 0u;
    uint32_t rem_secs = rem_ticks / RS_MP_SIM_HZ;
    snprintf(out, cap, "%02u:%02u", rem_secs / 60u, rem_secs % 60u);
}

static void draw_score_bar(int width, const struct rs_mp_client *c, float sz)
{
    char red_txt[64];
    char blue_txt[64];
    char clk_txt[16];
    const char *pill_txt = "256P OPEN WORLD";
    snprintf(red_txt, sizeof(red_txt), "RED SQUADRON  %d  (%u)",
             (int)c->env.team_score[RS_MP_TEAM_RED], (unsigned)c->env.red_alive);
    snprintf(blue_txt, sizeof(blue_txt), "(%u)  %d  BLUE SQUADRON",
             (unsigned)c->env.blue_alive, (int)c->env.team_score[RS_MP_TEAM_BLUE]);
    format_match_clock(&c->env, clk_txt, sizeof(clk_txt));

    float team_fsz = sz * 0.88f;
    float clk_fsz = sz * 1.02f;
    float pill_fsz = sz * 0.64f;
    float rw = rs_ui_measure_text(red_txt, team_fsz, true);
    float bw = rs_ui_measure_text(blue_txt, team_fsz, true);
    float cw = rs_ui_measure_text(clk_txt, clk_fsz, true);
    float pw = rs_ui_measure_text(pill_txt, pill_fsz, true) + sz * 0.9f;
    float center_w = fmaxf(cw, pw) + sz * 1.1f;
    float side_w = fmaxf(rw, bw) + sz * 1.4f;
    float bar_w = side_w * 2.0f + center_w + sz * 0.8f;
    float bar_h = sz * 2.45f;
    float x = ((float)width - bar_w) * 0.5f;
    float y = sz * 0.55f;

    Rectangle box = {x, y, bar_w, bar_h};
    DrawRectangleRounded(box, 0.22f, 8, glass_bg(218));
    DrawRectangleRoundedLinesEx(box, 0.22f, 8, 1.3f, (Color){142, 178, 218, 135});
    DrawRectangleRounded((Rectangle){x + 4.0f, y + 6.0f, 3.5f, bar_h - 12.0f},
                         0.5f, 4, red_accent());
    DrawRectangleRounded((Rectangle){x + bar_w - 7.5f, y + 6.0f, 3.5f, bar_h - 12.0f},
                         0.5f, 4, blue_accent());

    float text_y = y + (bar_h - team_fsz) * 0.5f;
    rs_ui_draw_text_shadow(red_txt, x + sz * 0.85f, text_y, team_fsz,
                           (Color){255, 146, 134, 255}, true);
    rs_ui_draw_text_shadow(blue_txt, x + bar_w - sz * 0.85f - bw, text_y, team_fsz,
                           (Color){146, 224, 255, 255}, true);

    float cx = (float)width * 0.5f;
    rs_ui_draw_text_shadow(clk_txt, cx - cw * 0.5f, y + sz * 0.22f,
                           clk_fsz, RAYWHITE, true);
    Rectangle pill = {cx - pw * 0.5f, y + sz * 1.36f, pw, sz * 0.86f};
    DrawRectangleRounded(pill, 0.48f, 6, (Color){18, 54, 52, 220});
    DrawRectangleRoundedLinesEx(pill, 0.48f, 6, 1.0f, Fade(friendly_col(), 0.72f));
    float pill_tw = rs_ui_measure_text(pill_txt, pill_fsz, true);
    rs_ui_draw_text_shadow(pill_txt, cx - pill_tw * 0.5f,
                           pill.y + (pill.height - pill_fsz) * 0.5f,
                           pill_fsz, friendly_col(), true);
}

static void draw_damage_vignette(int width, int height, float timer)
{
    if (timer <= 0.0f)
        return;
    float a = clampf(timer * 2.2f, 0.0f, 0.65f);
    float edge = fmaxf(14.0f, (float)height * 0.032f);
    Color col = Fade((Color){245, 48, 42, 255}, a * 0.55f);
    DrawRectangleRounded((Rectangle){0.0f, 0.0f, (float)width, edge}, 0.0f, 2, col);
    DrawRectangleRounded((Rectangle){0.0f, (float)height - edge, (float)width, edge},
                         0.0f, 2, col);
    DrawRectangleRounded((Rectangle){0.0f, edge, edge, (float)height - edge * 2.0f},
                         0.0f, 2, col);
    DrawRectangleRounded((Rectangle){(float)width - edge, edge, edge,
                                     (float)height - edge * 2.0f}, 0.0f, 2, col);
    DrawRectangleRoundedLinesEx((Rectangle){4.0f, 4.0f, (float)width - 8.0f,
                                            (float)height - 8.0f},
                                0.02f, 4, 3.0f, Fade(red_accent(), a));
}

static void draw_crosshair_ticks(float cx, float cy, float gap, float arm,
                                 float thick, Color col)
{
    DrawLineEx((Vector2){cx - gap - arm, cy}, (Vector2){cx - gap, cy}, thick, col);
    DrawLineEx((Vector2){cx + gap, cy}, (Vector2){cx + gap + arm, cy}, thick, col);
    DrawLineEx((Vector2){cx, cy - gap - arm}, (Vector2){cx, cy - gap}, thick, col);
    DrawLineEx((Vector2){cx, cy + gap}, (Vector2){cx, cy + gap + arm}, thick, col);
}

static void draw_hit_marker(float cx, float cy, float timer)
{
    if (timer <= 0.0f)
        return;
    float a = clampf(timer * 3.5f, 0.0f, 1.0f);
    float r0 = 6.0f;
    float r1 = 16.0f;
    Color sh = Fade(BLACK, a * 0.65f);
    Color fg = Fade(gold_col(), a);
    DrawLineEx((Vector2){cx - r1, cy - r1}, (Vector2){cx - r0, cy - r0}, 3.6f, sh);
    DrawLineEx((Vector2){cx + r0, cy - r0}, (Vector2){cx + r1, cy - r1}, 3.6f, sh);
    DrawLineEx((Vector2){cx - r1, cy + r1}, (Vector2){cx - r0, cy + r0}, 3.6f, sh);
    DrawLineEx((Vector2){cx + r0, cy + r0}, (Vector2){cx + r1, cy + r1}, 3.6f, sh);
    DrawLineEx((Vector2){cx - r1, cy - r1}, (Vector2){cx - r0, cy - r0}, 2.2f, fg);
    DrawLineEx((Vector2){cx + r0, cy - r0}, (Vector2){cx + r1, cy - r1}, 2.2f, fg);
    DrawLineEx((Vector2){cx - r1, cy + r1}, (Vector2){cx - r0, cy + r0}, 2.2f, fg);
    DrawLineEx((Vector2){cx + r0, cy + r0}, (Vector2){cx + r1, cy + r1}, 2.2f, fg);
}

static void draw_combat_reticle(int width, int height, const struct rs_mp_client *c,
                                const struct rs_session *s)
{
    draw_damage_vignette(width, height, c->damage_flash_timer);
    float cx = (float)width * 0.5f;
    float cy = (float)height * 0.5f;
    bool manual_flight = (c->spec_mode == RS_MP_SPEC_NONE) &&
                         (!s || !s->auto_ring_race);
    if (manual_flight) {
        draw_crosshair_ticks(cx, cy, 8.0f, 12.0f, 3.0f, Fade(BLACK, 0.48f));
        draw_crosshair_ticks(cx, cy, 8.0f, 12.0f, 1.5f, (Color){228, 246, 255, 195});
        DrawRectangleRounded((Rectangle){cx - 1.5f, cy - 1.5f, 3.0f, 3.0f},
                             0.5f, 4, (Color){240, 252, 255, 220});
    }
    draw_hit_marker(cx, cy, c->hit_marker_timer);
}

static const char *conn_state_label(enum rs_mp_conn_state st)
{
    switch (st) {
    case RS_MP_CONN_JOINED:
        return "ONLINE";
    case RS_MP_CONN_CONNECTING:
        return "CONNECTING";
    case RS_MP_CONN_RECONNECTING:
        return "RECONNECTING";
    case RS_MP_CONN_OFFLINE:
    default:
        return "OFFLINE";
    }
}

static Color conn_state_color(enum rs_mp_conn_state st)
{
    switch (st) {
    case RS_MP_CONN_JOINED:
        return friendly_col();
    case RS_MP_CONN_CONNECTING:
        return gold_col();
    case RS_MP_CONN_RECONNECTING:
        return (Color){255, 152, 74, 255};
    case RS_MP_CONN_OFFLINE:
    default:
        return (Color){168, 178, 194, 255};
    }
}

static float draw_telemetry_card(int width, const struct rs_mp_client *c, float sz)
{
    float pad = sz * 0.62f;
    float row_h = sz * 1.06f;
    float fsz = sz * 0.74f;
    float panel_w = sz * 21.6f;
    float panel_h = pad * 2.0f + row_h * 4.0f;
    float x = (float)width - panel_w - sz * 0.75f;
    float y = sz * 0.55f;
    Color st_col = conn_state_color(c->state);

    Rectangle box = {x, y, panel_w, panel_h};
    DrawRectangleRounded(box, 0.14f, 8, glass_bg(212));
    DrawRectangleRoundedLinesEx(box, 0.14f, 8, 1.2f, Fade(st_col, 0.52f));
    DrawRectangleRounded((Rectangle){x + 3.0f, y + 7.0f, 3.2f, panel_h - 14.0f},
                         0.5f, 4, st_col);

    char r1[96];
    char r2[96];
    char r3[112];
    char r4[96];
    snprintf(r1, sizeof(r1), "%s  |  RTT %.0f ms | LOSS %.1f%% | RX %.0f kbps",
             conn_state_label(c->state), c->stats.rtt_ms,
             c->stats.packet_loss_pct, c->stats.rx_kbps);
    snprintf(r2, sizeof(r2), "CELL #%u | HANDOFFS %u",
             (unsigned)local_cell_of(c), (unsigned)c->stats.cell_handoffs);
    snprintf(r3, sizeof(r3), "HUMANS %d | GPU %d | HEADLESS %d | BOTS %d | DRONES %u",
             c->human_players, c->gpu_clients, c->headless_clients,
             c->local_sim_bots, (unsigned)c->env.active_drones);
    snprintf(r4, sizeof(r4), "VIS %d (%d/%d/%d)  N/M/F",
             c->stats.visible_aircraft, c->stats.lod_near_count,
             c->stats.lod_mid_count, c->stats.lod_far_count);

    float tx = x + pad + 4.0f;
    float ry = y + pad;
    rs_ui_draw_text_shadow(r1, tx, ry, fsz, st_col, true);
    rs_ui_draw_text_shadow(r2, tx, ry + row_h, fsz, (Color){184, 228, 255, 255}, false);
    rs_ui_draw_text_shadow(r3, tx, ry + row_h * 2.0f, fsz * 0.94f,
                           (Color){222, 232, 242, 255}, false);
    rs_ui_draw_text_shadow(r4, tx, ry + row_h * 3.0f, fsz * 0.94f,
                           (Color){168, 206, 224, 255}, false);
    return y + panel_h + sz * 0.42f;
}

static Color event_accent_color(const struct rs_mp_kill_event *ev)
{
    switch (ev->kind) {
    case 0:
        return ev->killer_team == RS_MP_TEAM_RED ? red_accent() : blue_accent();
    case 1:
        return friendly_col();
    case 2:
        return gold_col();
    case 3:
        return (Color){140, 206, 255, 255};
    case 4:
        return (Color){255, 168, 88, 255};
    default:
        return RAYWHITE;
    }
}

static void draw_kill_feed(int width, float start_y, const struct rs_mp_client *c,
                           float sz)
{
    int total = c->kill_feed_count;
    if (total > RS_MP_MAX_KILL_FEED)
        total = RS_MP_MAX_KILL_FEED;
    if (total <= 0)
        return;

    int start_idx = total > MP_UI_MAX_FEED ? total - MP_UI_MAX_FEED : 0;
    float fsz = sz * 0.76f;
    float row_h = sz * 1.38f;
    float right_x = (float)width - sz * 0.75f;
    float y = start_y;

    for (int i = total - 1; i >= start_idx; --i) {
        const struct rs_mp_kill_event *ev = &c->kill_feed[i];
        if (!ev->text[0] || ev->age_s >= 9.0f)
            continue;
        float alpha = ev->age_s < 5.0f ? 1.0f : clampf((9.0f - ev->age_s) * 0.25f, 0.0f, 1.0f);
        float tw = rs_ui_measure_text(ev->text, fsz, false);
        float pw = fmaxf(tw + sz * 1.35f, sz * 10.5f);
        float px = right_x - pw;
        Color acc = event_accent_color(ev);
        Rectangle pill = {px, y, pw, row_h};
        DrawRectangleRounded(pill, 0.24f, 6, Fade(glass_bg(205), alpha));
        DrawRectangleRoundedLinesEx(pill, 0.24f, 6, 1.0f, Fade(acc, alpha * 0.50f));
        DrawRectangleRounded((Rectangle){px + 3.0f, y + 4.0f, 3.0f, row_h - 8.0f},
                             0.5f, 4, Fade(acc, alpha));
        rs_ui_draw_text_shadow(ev->text, px + sz * 0.65f, y + (row_h - fsz) * 0.5f,
                               fsz, Fade(RAYWHITE, alpha), false);
        y += row_h + sz * 0.24f;
    }
}

static void draw_drone_bar(int width, int height, const struct rs_mp_client *c, float sz)
{
    static const char *const labels[RS_DRONE_CMD_COUNT] = {
        "[1] FOLLOW",  "[2] FORM UP", "[3] PROTECT",
        "[4] DEFEND",  "[5] REGROUP", "[6] RTB",
    };
    const char *hints = "[F] FIRE   |   [F8] SCOREBOARD   |   [F7] SUNSET";
    float btn_fsz = sz * 0.74f;
    float hint_fsz = sz * 0.68f;
    float gap = sz * 0.34f;
    float btn_h = sz * 1.42f;
    float widths[RS_DRONE_CMD_COUNT];
    float row_w = 0.0f;
    for (int i = 0; i < RS_DRONE_CMD_COUNT; ++i) {
        widths[i] = rs_ui_measure_text(labels[i], btn_fsz, true) + sz * 0.85f;
        row_w += widths[i] + (i > 0 ? gap : 0.0f);
    }

    float pad_x = sz * 0.65f;
    float pad_y = sz * 0.42f;
    float box_w = row_w + pad_x * 2.0f;
    float box_h = btn_h + hint_fsz + pad_y * 2.5f;
    float bottom_off = c->spec_mode != RS_MP_SPEC_NONE ? sz * 4.55f : sz * 0.65f;
    float bx = ((float)width - box_w) * 0.5f;
    float by = (float)height - box_h - bottom_off;

    Rectangle frame = {bx, by, box_w, box_h};
    DrawRectangleRounded(frame, 0.20f, 8, glass_bg(214));
    DrawRectangleRoundedLinesEx(frame, 0.20f, 8, 1.2f, (Color){132, 168, 206, 128});

    float cur_x = bx + pad_x;
    float btn_y = by + pad_y;
    for (int i = 0; i < RS_DRONE_CMD_COUNT; ++i) {
        bool active = (c->active_drone_cmd == (uint8_t)i);
        Rectangle btn = {cur_x, btn_y, widths[i], btn_h};
        Color bg = active ? (Color){24, 92, 86, 232} : (Color){18, 24, 36, 205};
        Color bd = active ? friendly_col() : (Color){92, 114, 142, 130};
        Color fg = active ? RAYWHITE : (Color){182, 198, 218, 255};
        DrawRectangleRounded(btn, 0.30f, 6, bg);
        DrawRectangleRoundedLinesEx(btn, 0.30f, 6, active ? 1.5f : 1.0f, bd);
        float tw = rs_ui_measure_text(labels[i], btn_fsz, active);
        rs_ui_draw_text_shadow(labels[i], cur_x + (widths[i] - tw) * 0.5f,
                               btn_y + (btn_h - btn_fsz) * 0.5f,
                               btn_fsz, fg, active);
        cur_x += widths[i] + gap;
    }

    float hw = rs_ui_measure_text(hints, hint_fsz, false);
    rs_ui_draw_text_shadow(hints, ((float)width - hw) * 0.5f,
                           btn_y + btn_h + pad_y * 0.55f,
                           hint_fsz, (Color){176, 196, 216, 240}, false);
}

static const char *player_type_tag(uint8_t flags)
{
    if (flags & RS_MP_PF_GPU_CLIENT)
        return "[GPU]";
    if (flags & RS_MP_PF_BOT)
        return "[AI]";
    return "[NET]";
}

static bool score_row_better(struct score_row a, struct score_row b)
{
    if (a.score != b.score)
        return a.score > b.score;
    if (a.kills != b.kills)
        return a.kills > b.kills;
    return a.slot < b.slot;
}

static void insert_score_row(struct score_row out[MP_UI_TOP_N], int *count,
                             struct score_row item)
{
    int n = *count;
    if (n == MP_UI_TOP_N && !score_row_better(item, out[n - 1]))
        return;
    int pos = n < MP_UI_TOP_N ? n : MP_UI_TOP_N - 1;
    while (pos > 0 && score_row_better(item, out[pos - 1])) {
        out[pos] = out[pos - 1];
        --pos;
    }
    out[pos] = item;
    if (n < MP_UI_TOP_N)
        *count = n + 1;
}

static int collect_team_top10(const struct rs_mp_client *c, uint8_t team,
                              struct score_row out[MP_UI_TOP_N])
{
    int count = 0;
    for (int i = 0; i < RS_MP_MAX_PLAYERS; ++i) {
        const struct rs_mp_player *p = &c->players[i];
        if (!p->occupied || p->team != team)
            continue;
        insert_score_row(out, &count, (struct score_row){i, p->score, p->kills});
    }
    return count;
}

static void draw_scoreboard_row(float x, float y, float w, float row_h, float fsz,
                                const struct rs_mp_player *p, bool is_local)
{
    if (is_local) {
        DrawRectangleRounded((Rectangle){x, y - 2.0f, w, row_h}, 0.18f, 4,
                             (Color){36, 62, 82, 165});
    }
    const char *name = p->callsign[0] ? p->callsign : "PILOT";
    Color fg = is_local ? gold_col() : RAYWHITE;
    char k_buf[16];
    char d_buf[16];
    char s_buf[24];
    char c_buf[16];
    snprintf(k_buf, sizeof(k_buf), "%u", (unsigned)p->kills);
    snprintf(d_buf, sizeof(d_buf), "%u", (unsigned)p->deaths);
    snprintf(s_buf, sizeof(s_buf), "%d", (int)p->score);
    snprintf(c_buf, sizeof(c_buf), "#%u", (unsigned)p->cell_id);

    rs_ui_draw_text_shadow(name, x + 6.0f, y, fsz, fg, is_local);
    rs_ui_draw_text_shadow(k_buf, x + w * 0.44f, y, fsz, fg, false);
    rs_ui_draw_text_shadow(d_buf, x + w * 0.54f, y, fsz, fg, false);
    rs_ui_draw_text_shadow(s_buf, x + w * 0.64f, y, fsz, fg, true);
    rs_ui_draw_text_shadow(c_buf, x + w * 0.78f, y, fsz, (Color){166, 208, 232, 255}, false);
    rs_ui_draw_text_shadow(player_type_tag(p->flags), x + w * 0.87f, y, fsz * 0.92f,
                           (Color){174, 224, 206, 255}, false);
}

static void draw_scoreboard_col(float x, float y, float w, float sz,
                                const struct rs_mp_client *c, uint8_t team)
{
    bool is_red = (team == RS_MP_TEAM_RED);
    Color accent = is_red ? red_accent() : blue_accent();
    char hdr[64];
    snprintf(hdr, sizeof(hdr), "%s   %d PTS   (%u ALIVE)",
             is_red ? "RED SQUADRON" : "BLUE SQUADRON",
             (int)c->env.team_score[team],
             (unsigned)(is_red ? c->env.red_alive : c->env.blue_alive));
    rs_ui_draw_text_shadow(hdr, x + 6.0f, y, sz * 0.92f, accent, true);

    float ry = y + sz * 1.32f;
    float col_fsz = sz * 0.68f;
    Color muted = {152, 174, 198, 240};
    rs_ui_draw_text_shadow("CALLSIGN", x + 6.0f, ry, col_fsz, muted, true);
    rs_ui_draw_text_shadow("K", x + w * 0.44f, ry, col_fsz, muted, true);
    rs_ui_draw_text_shadow("D", x + w * 0.54f, ry, col_fsz, muted, true);
    rs_ui_draw_text_shadow("SCORE", x + w * 0.64f, ry, col_fsz, muted, true);
    rs_ui_draw_text_shadow("CELL", x + w * 0.78f, ry, col_fsz, muted, true);
    rs_ui_draw_text_shadow("TYPE", x + w * 0.87f, ry, col_fsz, muted, true);
    DrawLineEx((Vector2){x, ry + sz * 0.92f}, (Vector2){x + w, ry + sz * 0.92f},
               1.0f, Fade(accent, 0.45f));

    struct score_row rows[MP_UI_TOP_N];
    int count = collect_team_top10(c, team, rows);
    float row_h = sz * 1.18f;
    float row_fsz = sz * 0.76f;
    ry += sz * 1.12f;
    for (int i = 0; i < count; ++i) {
        const struct rs_mp_player *p = &c->players[rows[i].slot];
        draw_scoreboard_row(x, ry, w, row_h, row_fsz, p,
                            rows[i].slot == (int)c->local_slot);
        ry += row_h;
    }
}

static void draw_scoreboard_overlay(int width, int height,
                                    const struct rs_mp_client *c, float sz)
{
    if (!c->scoreboard_open && !c->env.match_over)
        return;

    DrawRectangleRounded((Rectangle){0.0f, 0.0f, (float)width, (float)height},
                         0.0f, 2, (Color){6, 9, 15, 168});

    float panel_w = fminf((float)width - sz * 2.0f, sz * 48.0f);
    float panel_h = sz * 19.2f;
    float x = ((float)width - panel_w) * 0.5f;
    float y = ((float)height - panel_h) * 0.5f;
    Rectangle card = {x, y, panel_w, panel_h};
    DrawRectangleRounded(card, 0.06f, 10, glass_bg(234));
    DrawRectangleRoundedLinesEx(card, 0.06f, 10, 1.5f,
                                c->env.match_over ? gold_col()
                                                  : (Color){126, 174, 218, 160});

    const char *title = "SKY WAR 256 — SQUADRON STANDINGS";
    Color title_col = RAYWHITE;
    if (c->env.match_over) {
        if (c->env.team_score[0] == c->env.team_score[1]) {
            title = "MATCH COMPLETE — SQUADRON DRAW";
            title_col = gold_col();
        } else if (c->env.winning_team == RS_MP_TEAM_RED) {
            title = "RED SQUADRON VICTORY";
            title_col = red_accent();
        } else {
            title = "BLUE SQUADRON VICTORY";
            title_col = blue_accent();
        }
    }
    float title_fsz = sz * 1.24f;
    float tw = rs_ui_measure_text(title, title_fsz, true);
    rs_ui_draw_text_shadow(title, ((float)width - tw) * 0.5f, y + sz * 0.85f,
                           title_fsz, title_col, true);

    float pad = sz * 1.15f;
    float gap = sz * 1.3f;
    float col_w = (panel_w - pad * 2.0f - gap) * 0.5f;
    float col_y = y + sz * 2.75f;
    draw_scoreboard_col(x + pad, col_y, col_w, sz, c, RS_MP_TEAM_RED);
    draw_scoreboard_col(x + pad + col_w + gap, col_y, col_w, sz, c, RS_MP_TEAM_BLUE);
}

static const char *spec_mode_label(enum rs_mp_spec_mode mode)
{
    switch (mode) {
    case RS_MP_SPEC_FOLLOW:
        return "FOLLOW CAM";
    case RS_MP_SPEC_BATTLE_ORBIT:
        return "BATTLE ORBIT";
    case RS_MP_SPEC_AUTO_SHOWCASE:
        return "AUTO SHOWCASE";
    case RS_MP_SPEC_NONE:
    default:
        return "LIVE";
    }
}

static void draw_spectator_banner(int width, int height,
                                  const struct rs_mp_client *c, float sz)
{
    if (c->spec_mode == RS_MP_SPEC_NONE)
        return;

    const char *headline =
        "Z23 SKY WAR 256  -  LIVE NETWORKED SIMULATION  |  AUTOMATED FLEET + HUMAN PILOT";
    const char *target = "OPEN WORLD";
    if (c->spec_target_slot < RS_MP_MAX_PLAYERS &&
        c->players[c->spec_target_slot].occupied &&
        c->players[c->spec_target_slot].callsign[0]) {
        target = c->players[c->spec_target_slot].callsign;
    }
    char sub[128];
    snprintf(sub, sizeof(sub), "%s  |  CAM: %s  |  %u ACTIVE AIRCRAFT  |  %u COMPANION DRONES",
             spec_mode_label(c->spec_mode), target,
             (unsigned)c->env.active_players, (unsigned)c->env.active_drones);

    float h_fsz = sz * 0.86f;
    float s_fsz = sz * 0.72f;
    float hw = rs_ui_measure_text(headline, h_fsz, true);
    float sw = rs_ui_measure_text(sub, s_fsz, false);
    float box_w = fminf((float)width - sz * 1.5f, fmaxf(hw, sw) + sz * 2.4f);
    float box_h = sz * 2.85f;
    float bx = ((float)width - box_w) * 0.5f;
    float by = (float)height - box_h - sz * 0.75f;

    Rectangle bar = {bx, by, box_w, box_h};
    DrawRectangleRounded(bar, 0.18f, 8, glass_bg(224));
    DrawRectangleRoundedLinesEx(bar, 0.18f, 8, 1.3f, Fade(blue_accent(), 0.62f));
    DrawRectangleRounded((Rectangle){bx + 4.0f, by + 6.0f, 4.0f, box_h - 12.0f},
                         0.5f, 4, red_accent());

    rs_ui_draw_text_shadow(headline, bx + sz * 0.95f, by + sz * 0.45f,
                           h_fsz, RAYWHITE, true);
    rs_ui_draw_text_shadow(sub, bx + sz * 0.95f, by + sz * 1.55f,
                           s_fsz, (Color){164, 222, 255, 255}, false);
}

void rs_mp_ui_draw(int width, int height, const struct rs_mp_client *c,
                   const struct rs_session *s, const float view_proj[16],
                   struct rs_vec3 cam_pos)
{
    if (!c || !c->enabled || width <= 0 || height <= 0)
        return;

    float sz = clampf((float)height / 54.0f, 13.0f, 26.0f);
    draw_iff_markers(width, height, c, view_proj, cam_pos, sz);
    draw_combat_reticle(width, height, c, s);
    draw_score_bar(width, c, sz);
    float feed_y = draw_telemetry_card(width, c, sz);
    draw_kill_feed(width, feed_y, c, sz);
    draw_drone_bar(width, height, c, sz);
    draw_spectator_banner(width, height, c, sz);
    draw_scoreboard_overlay(width, height, c, sz);
}
