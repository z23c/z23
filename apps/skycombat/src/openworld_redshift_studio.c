/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
/* Purpose: in-game Live Creator Studio, guided LEARN mode, and AI live creation bridge for Redshift. */
#include "sky_combat/openworld_redshift_studio.h"
#include "sky_combat/openworld_redshift_font.h"
#include "sky_combat/openworld_redshift_live.h"
#include "raylib.h"

#include <ctype.h>
#include <inttypes.h>
#include <math.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

enum {
    STUDIO_VISIBLE_ROWS = 10,
    STUDIO_CODE_MAX_LINES = 11,
    STUDIO_AI_FILE_MAX = 8192,
    STUDIO_CFG_FILE_MAX = 4096,
};

static const char k_showcase_ai_prompt[] =
    "Make my airplane metallic blue, change the weather to sunset, "
    "and give me triple points for perfect ring crossings.";

struct studio_paint_preset { const char *name; float rgb[3]; float metallic; float roughness; };
struct studio_trail_preset { const char *name; float rgb[3]; };
struct studio_tod_preset {
    const char *name;
    float sun_warmth;
    float sun_col[3], sky_zen[3], sky_hor[3], cloud_tint[3], sun_tint[3];
};

static const struct studio_paint_preset k_paint_presets[RS_STUDIO_PAINT_COUNT] = {
    {"Stock Scarlet",       {0.78f, 0.14f, 0.12f}, 0.22f, 0.34f},
    {"Metallic Royal Blue", {0.06f, 0.22f, 0.72f}, 0.68f, 0.18f},
    {"Golden Ace",          {0.86f, 0.64f, 0.14f}, 0.78f, 0.20f},
    {"Midnight Stealth",    {0.07f, 0.08f, 0.11f}, 0.42f, 0.52f},
    {"Emerald Aero",        {0.05f, 0.52f, 0.26f}, 0.58f, 0.22f},
};

static const struct studio_trail_preset k_trail_presets[RS_STUDIO_TRAIL_COUNT] = {
    {"Ice White",     {0.85f, 0.94f, 1.00f}},
    {"Neon Cyan",     {0.14f, 0.92f, 1.00f}},
    {"Solar Gold",    {1.00f, 0.82f, 0.18f}},
    {"Crimson Turbo", {1.00f, 0.24f, 0.16f}},
    {"Emerald",       {0.18f, 0.95f, 0.48f}},
};

static const struct studio_tod_preset k_tod_presets[RS_STUDIO_TOD_COUNT] = {
    {"Crisp Daylight",  0.12f, {1.00f, 1.00f, 1.00f}, {0.03f, 0.13f, 0.46f}, {0.52f, 0.72f, 0.92f}, {1.00f, 0.99f, 0.97f}, {1.00f, 1.00f, 1.00f}},
    {"Golden Sunset",   0.92f, {1.38f, 0.72f, 0.34f}, {0.06f, 0.12f, 0.36f}, {1.10f, 0.56f, 0.28f}, {1.00f, 0.84f, 0.66f}, {1.18f, 0.88f, 0.68f}},
    {"Alpine Dawn",    -0.18f, {1.06f, 1.08f, 1.16f}, {0.02f, 0.13f, 0.50f}, {0.52f, 0.74f, 0.94f}, {0.94f, 0.97f, 1.00f}, {0.96f, 1.02f, 1.10f}},
    {"Amber Twilight",  0.68f, {1.24f, 0.62f, 0.40f}, {0.04f, 0.06f, 0.24f}, {0.92f, 0.44f, 0.34f}, {0.98f, 0.74f, 0.64f}, {1.10f, 0.78f, 0.68f}},
};

enum studio_row_kind { ROW_PRESET_PAINT = 0, ROW_PRESET_TRAIL, ROW_PRESET_TOD, ROW_FLOAT, ROW_INT };

struct studio_row_desc {
    const char *label;
    enum studio_row_kind kind;
    size_t offset;
    float min_v, max_v, step;
    const char *suffix;
};

static const struct studio_row_desc k_rows[RS_STUDIO_ROW_COUNT] = {
    {"Aircraft Paint",   ROW_PRESET_PAINT, offsetof(struct rs_studio_params, paint_preset),        0.0f,    4.0f,    1.0f,  ""},
    {"Metallic Finish",  ROW_FLOAT,        offsetof(struct rs_studio_params, metallic),            0.00f,   1.00f,   0.05f, ""},
    {"Surface Rough",    ROW_FLOAT,        offsetof(struct rs_studio_params, roughness),           0.05f,   0.95f,   0.05f, ""},
    {"Wingtip Trails",   ROW_PRESET_TRAIL, offsetof(struct rs_studio_params, trail_preset),        0.0f,    4.0f,    1.0f,  ""},
    {"Trail Intensity",  ROW_FLOAT,        offsetof(struct rs_studio_params, trail_intensity),     0.00f,   3.00f,   0.15f, "x"},
    {"Trail Always On",  ROW_FLOAT,        offsetof(struct rs_studio_params, trail_always_on),     0.00f,   1.00f,   0.10f, ""},
    {"Time of Day",      ROW_PRESET_TOD,   offsetof(struct rs_studio_params, tod_preset),          0.0f,    3.0f,    1.0f,  ""},
    {"Sun Warmth",       ROW_FLOAT,        offsetof(struct rs_studio_params, sun_warmth),         -0.50f,   1.20f,   0.10f, ""},
    {"Cloud Density",    ROW_FLOAT,        offsetof(struct rs_studio_params, cloud_density),       0.20f,   2.00f,   0.10f, "x"},
    {"Cloud Shadows",    ROW_FLOAT,        offsetof(struct rs_studio_params, cloud_shadow),        0.00f,   0.70f,   0.05f, ""},
    {"Atmos Haze",       ROW_FLOAT,        offsetof(struct rs_studio_params, haze_scale),          0.30f,   2.50f,   0.10f, "x"},
    {"Engine Thrust",    ROW_FLOAT,        offsetof(struct rs_studio_params, thrust_scale),        0.60f,   1.60f,   0.05f, "x"},
    {"Roll Agility",     ROW_FLOAT,        offsetof(struct rs_studio_params, roll_scale),          0.60f,   1.80f,   0.05f, "x"},
    {"Pitch Agility",    ROW_FLOAT,        offsetof(struct rs_studio_params, pitch_scale),         0.60f,   1.80f,   0.05f, "x"},
    {"Ring Base Pts",    ROW_INT,          offsetof(struct rs_studio_params, ring_base_pts),     100.0f, 1000.0f,   50.0f, " pts"},
    {"Bullseye Mult",    ROW_INT,          offsetof(struct rs_studio_params, bullseye_mult),       1.0f,    5.0f,    1.0f,  "X"},
    {"Rival Speed",      ROW_FLOAT,        offsetof(struct rs_studio_params, rival_speed_scale),   0.60f,   1.60f,   0.05f, "x"},
    {"Rival Agility",    ROW_FLOAT,        offsetof(struct rs_studio_params, rival_agility_scale), 0.60f,   1.60f,   0.05f, "x"},
};

/* ---------- Small Utility Helpers ---------- */

static float studio_clampf(float v, float lo, float hi) { return v < lo ? lo : (v > hi ? hi : v); }
static int studio_clampi(int v, int lo, int hi) { return v < lo ? lo : (v > hi ? hi : v); }
static float studio_lerpf(float a, float b, float t) { return a + (b - a) * t; }

static void studio_copy_str(char *dst, size_t cap, const char *src)
{
    if (!dst || cap == 0) return;
    if (!src) { dst[0] = '\0'; return; }
    size_t n = strlen(src);
    if (n >= cap) n = cap - 1u;
    memcpy(dst, src, n);
    dst[n] = '\0';
}

static void studio_append_str(char *dst, size_t cap, const char *src)
{
    if (!dst || !src || cap == 0) return;
    size_t cur = strlen(dst);
    if (cur + 1u < cap) studio_copy_str(dst + cur, cap - cur, src);
}

static uint64_t studio_fnv1a(const char *data, size_t len)
{
    uint64_t h = 14695981039346656037ull;
    for (size_t i = 0; i < len; ++i)
        h = (h ^ (uint64_t)(unsigned char)data[i]) * 1099511628211ull;
    return h == 0 ? 1ull : h;
}

static void studio_path_join(char *out, size_t cap, const char *dir, const char *leaf)
{
    if (!out || cap == 0) return;
    if (!dir || !dir[0]) { studio_copy_str(out, cap, leaf); return; }
    char last = dir[strlen(dir) - 1u];
    const char *sep = (last == '/' || last == '\\') ? "" : "/";
    (void)snprintf(out, cap, "%s%s%s", dir, sep, leaf ? leaf : "");
}

static void studio_dirname(char *out, size_t cap, const char *path)
{
    if (!out || cap == 0) return;
    if (!path || !path[0]) { out[0] = '\0'; return; }
    const char *a = strrchr(path, '/');
    const char *b = strrchr(path, '\\');
    const char *sep = (b && (!a || b > a)) ? b : a;
    if (!sep) { studio_copy_str(out, cap, "."); return; }
    size_t n = (size_t)(sep - path);
    if (n >= cap) n = cap - 1u;
    memcpy(out, path, n);
    out[n] = '\0';
}

static bool studio_read_text_file(const char *path, char *buf, size_t cap, size_t *len_out)
{
    if (len_out) *len_out = 0;
    if (!path || !path[0] || !buf || cap < 2u) return false;
    FILE *f = fopen(path, "rb");
    if (!f) return false;
    size_t n = fread(buf, 1u, cap - 1u, f);
    bool err = ferror(f) != 0;
    (void)fclose(f);
    if (err || n == 0) return false;
    buf[n] = '\0';
    if (len_out) *len_out = n;
    return true;
}

static void studio_apply_paint_preset(struct rs_studio_params *p, int preset)
{
    int idx = studio_clampi(preset, 0, RS_STUDIO_PAINT_COUNT - 1);
    p->paint_preset = idx;
    memcpy(p->paint_rgb, k_paint_presets[idx].rgb, sizeof(p->paint_rgb));
    p->metallic = k_paint_presets[idx].metallic;
    p->roughness = k_paint_presets[idx].roughness;
}

static void studio_apply_trail_preset(struct rs_studio_params *p, int preset)
{
    int idx = studio_clampi(preset, 0, RS_STUDIO_TRAIL_COUNT - 1);
    p->trail_preset = idx;
    memcpy(p->trail_rgb, k_trail_presets[idx].rgb, sizeof(p->trail_rgb));
}

static void studio_apply_tod_preset(struct rs_studio_params *p, int preset)
{
    int idx = studio_clampi(preset, 0, RS_STUDIO_TOD_COUNT - 1);
    p->tod_preset = idx;
    p->sun_warmth = k_tod_presets[idx].sun_warmth;
}

static struct rs_studio_params studio_default_params(void)
{
    struct rs_studio_params p = {0};
    studio_apply_paint_preset(&p, 0);
    studio_apply_trail_preset(&p, 0);
    studio_apply_tod_preset(&p, 0);
    p.trail_intensity = 1.25f; p.trail_always_on = 0.35f;
    p.cloud_density = 1.00f;   p.cloud_shadow = 0.38f;   p.haze_scale = 1.00f;
    p.thrust_scale = 1.00f;    p.roll_scale = 1.00f;     p.pitch_scale = 1.00f;
    p.ring_base_pts = 250;     p.bullseye_mult = 2;
    p.rival_speed_scale = 1.00f; p.rival_agility_scale = 1.00f;
    return p;
}

static void studio_clamp_params(struct rs_studio_params *p)
{
    for (int i = 0; i < 3; ++i) {
        p->paint_rgb[i] = studio_clampf(p->paint_rgb[i], 0.0f, 1.0f);
        p->trail_rgb[i] = studio_clampf(p->trail_rgb[i], 0.0f, 1.0f);
    }
    for (int i = 0; i < RS_STUDIO_ROW_COUNT; ++i) {
        char *dst = (char *)p + k_rows[i].offset;
        if (k_rows[i].kind == ROW_FLOAT) {
            float fv = 0.0f;
            memcpy(&fv, dst, sizeof(fv));
            fv = studio_clampf(fv, k_rows[i].min_v, k_rows[i].max_v);
            memcpy(dst, &fv, sizeof(fv));
        } else {
            int iv = 0;
            memcpy(&iv, dst, sizeof(iv));
            iv = studio_clampi(iv, (int)k_rows[i].min_v, (int)k_rows[i].max_v);
            memcpy(dst, &iv, sizeof(iv));
        }
    }
}

static void studio_compute_sky_colors(const struct rs_studio_params *p,
                                      float sun_col[3], float sky_zen[3],
                                      float sky_hor[3], float sun_tint[3],
                                      float cloud_tint[3])
{
    int idx = studio_clampi(p->tod_preset, 0, RS_STUDIO_TOD_COUNT - 1);
    const struct studio_tod_preset *base = &k_tod_presets[idx];
    const struct studio_tod_preset *warm = &k_tod_presets[1];
    float delta = p->sun_warmth - base->sun_warmth;
    float blend = (idx == 0 && delta > 0.05f) ? studio_clampf(delta / 0.85f, 0.0f, 1.0f) : 0.0f;
    for (int i = 0; i < 3; ++i) {
        sun_col[i] = studio_lerpf(base->sun_col[i], warm->sun_col[i], blend);
        sky_zen[i] = studio_lerpf(base->sky_zen[i], warm->sky_zen[i], blend);
        sky_hor[i] = studio_lerpf(base->sky_hor[i], warm->sky_hor[i], blend);
        sun_tint[i] = studio_lerpf(base->sun_tint[i], warm->sun_tint[i], blend);
        cloud_tint[i] = studio_lerpf(base->cloud_tint[i], warm->cloud_tint[i], blend);
    }
}

/* ---------- Code Generators (C23 & GLSL 330 Core) ---------- */

size_t rs_studio_generate_c23(const struct rs_studio_params *p, char *buf, size_t cap)
{
    if (!p || !buf || cap < 64u) return 0;
    float sun_c[3], sky_z[3], sky_h[3], sun_t[3], cloud_t[3];
    studio_compute_sky_colors(p, sun_c, sky_z, sky_h, sun_t, cloud_t);
    int tod = studio_clampi(p->tod_preset, 0, RS_STUDIO_TOD_COUNT - 1);
    int n1 = snprintf(
        buf, cap,
        "/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */\n"
        "/* Purpose: live C23 gameplay rules generated by Z23 Live Studio. */\n"
        "#include \"sky_combat/rs_live_rules.h\"\n\n"
        "RS_LIVE_MODULE_BOILERPLATE()\n\n"
        "ZGM_EXPORT void rs_live_flight_rules(const struct rs_live_input *in,\n"
        "                                     struct rs_live_output *out)\n"
        "{\n"
        "    rs_live_set_text(out->rule_name, \"STUDIO: %s\");\n\n"
        "    /* 1. WINGTIP TRAILS */\n"
        "    rs_live_set_rgb(out->trail_rgb, %.3ff, %.3ff, %.3ff);\n"
        "    out->trail_intensity = %.2ff;\n"
        "    out->trail_width_scale = 1.15f;\n"
        "    out->trail_always_on = %.2ff;\n\n"
        "    /* 2. RING SCORING & BULLSEYE MULTIPLIER */\n"
        "    if (in->ring_crossed) {\n"
        "        int32_t speed_bonus = (in->speed_mps > 48.0f)\n"
        "                                  ? (int32_t)((in->speed_mps - 48.0f) * 5.0f)\n"
        "                                  : 0;\n"
        "        int32_t base_points = %d + speed_bonus;\n"
        "        int32_t combo = in->current_combo + 1;\n"
        "        if (in->ring_center_ratio < 0.35f) {\n"
        "            out->ring_points = (base_points * %d) + (combo * 50);\n"
        "            out->next_combo = combo;\n"
        "            out->ring_burst_intensity = 2.2f;\n"
        "            rs_live_set_rgb(out->ring_burst_rgb, 1.00f, 0.82f, 0.18f);\n"
        "            rs_live_set_text(out->ring_callout, \"BULLSEYE %dX! GOLDEN BURST\");\n"
        "        } else {\n"
        "            out->ring_points = base_points + (combo * 25);\n"
        "            out->next_combo = combo;\n"
        "            out->ring_burst_intensity = 1.0f;\n"
        "            rs_live_set_rgb(out->ring_burst_rgb, 0.35f, 0.95f, 0.60f);\n"
        "            rs_live_set_text(out->ring_callout, \"RING CLEARED!\");\n"
        "        }\n"
        "    }\n\n",
        k_tod_presets[tod].name,
        (double)p->trail_rgb[0], (double)p->trail_rgb[1], (double)p->trail_rgb[2],
        (double)p->trail_intensity, (double)p->trail_always_on,
        p->ring_base_pts, p->bullseye_mult, p->bullseye_mult);
    if (n1 <= 0 || (size_t)n1 >= cap) return 0;

    size_t pos = (size_t)n1;
    int n2 = snprintf(
        buf + pos, cap - pos,
        "    /* 3. ENGINE & WEATHER */\n"
        "    rs_live_set_rgb(out->exhaust_rgb, 0.55f, 0.54f, 0.52f);\n"
        "    out->exhaust_intensity = 1.00f;\n"
        "    out->boost_flame_intensity = in->boosting ? 1.45f : 0.35f;\n"
        "    out->sun_warmth = %.2ff;\n"
        "    out->haze_scale = %.2ff;\n"
        "    rs_live_set_rgb(out->cloud_tint_rgb, %.2ff, %.2ff, %.2ff);\n"
        "    out->bloom_scale = %.2ff;\n\n"
        "    /* 4. AIRCRAFT HANDLING & AI RIVAL */\n"
        "    out->roll_rate_scale = %.2ff;\n"
        "    out->pitch_rate_scale = %.2ff;\n"
        "    out->thrust_scale = %.2ff;\n"
        "    out->boost_power_scale = %.2ff;\n"
        "    out->rival_speed_scale = %.2ff;\n"
        "    out->rival_agility_scale = %.2ff;\n"
        "}\n",
        (double)p->sun_warmth, (double)p->haze_scale,
        (double)cloud_t[0], (double)cloud_t[1], (double)cloud_t[2],
        (double)(1.05f + 0.12f * fmaxf(0.0f, p->sun_warmth)),
        (double)p->roll_scale, (double)p->pitch_scale,
        (double)p->thrust_scale, (double)studio_clampf(p->thrust_scale, 0.8f, 1.5f),
        (double)p->rival_speed_scale, (double)p->rival_agility_scale);
    if (n2 <= 0 || pos + (size_t)n2 >= cap) return 0;
    return pos + (size_t)n2;
}

static bool studio_is_stock_paint(const struct rs_studio_params *p)
{
    return p->paint_preset == 0 &&
           fabsf(p->metallic - k_paint_presets[0].metallic) < 0.02f &&
           fabsf(p->roughness - k_paint_presets[0].roughness) < 0.02f;
}

size_t rs_studio_generate_glsl(const struct rs_studio_params *p, char *buf, size_t cap)
{
    if (!p || !buf || cap < 64u) return 0;
    float sun_c[3], sky_z[3], sky_h[3], sun_t[3], cloud_t[3];
    studio_compute_sky_colors(p, sun_c, sky_z, sky_h, sun_t, cloud_t);
    int tod = studio_clampi(p->tod_preset, 0, RS_STUDIO_TOD_COUNT - 1);
    int paint = studio_clampi(p->paint_preset, 0, RS_STUDIO_PAINT_COUNT - 1);

    int n1 = snprintf(
        buf, cap,
        "/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */\n"
        "/* Purpose: live GLSL 330 core look shader generated by Z23 Live Studio. */\n\n"
        "void rs_live_look_sky(inout vec3 sunColor, inout vec3 skyZenith,\n"
        "                      inout vec3 skyHorizon, inout float cloudDensity,\n"
        "                      inout float cloudShadowStrength, float timeSec)\n"
        "{\n"
        "    /* Time of Day: %s */\n"
        "    sunColor            = vec3(%.3f, %.3f, %.3f);\n"
        "    skyZenith           = vec3(%.3f, %.3f, %.3f);\n"
        "    skyHorizon          = vec3(%.3f, %.3f, %.3f);\n"
        "    cloudDensity        = %.3f;\n"
        "    cloudShadowStrength = %.3f;\n"
        "    if (timeSec < -1.0) { sunColor = vec3(1.0); }\n"
        "}\n\n",
        k_tod_presets[tod].name,
        (double)sun_c[0], (double)sun_c[1], (double)sun_c[2],
        (double)sky_z[0], (double)sky_z[1], (double)sky_z[2],
        (double)sky_h[0], (double)sky_h[1], (double)sky_h[2],
        (double)p->cloud_density, (double)p->cloud_shadow);
    if (n1 <= 0 || (size_t)n1 >= cap) return 0;

    size_t pos = (size_t)n1;
    char paint_body[160];
    if (studio_is_stock_paint(p)) {
        studio_copy_str(paint_body, sizeof(paint_body), "        albedo *= vec3(1.000, 1.000, 1.000);\n");
    } else {
        (void)snprintf(paint_body, sizeof(paint_body),
                       "        albedo    = vec3(%.3f, %.3f, %.3f);\n"
                       "        metallic  = %.3f;\n"
                       "        roughness = %.3f;\n",
                       (double)p->paint_rgb[0], (double)p->paint_rgb[1], (double)p->paint_rgb[2],
                       (double)p->metallic, (double)p->roughness);
    }
    int n2 = snprintf(
        buf + pos, cap - pos,
        "void rs_live_look_material(int matClass, inout vec3 albedo,\n"
        "                           inout float metallic, inout float roughness,\n"
        "                           inout vec3 sunTint, float timeSec)\n"
        "{\n"
        "    /* Aircraft Paint: %s */\n"
        "    if (matClass == 0) {\n%s    }\n"
        "    sunTint = vec3(%.3f, %.3f, %.3f);\n"
        "    if (timeSec < -1.0) { sunTint = vec3(1.0); }\n"
        "}\n",
        k_paint_presets[paint].name, paint_body,
        (double)sun_t[0], (double)sun_t[1], (double)sun_t[2]);
    if (n2 <= 0 || pos + (size_t)n2 >= cap) return 0;
    return pos + (size_t)n2;
}

static void studio_refresh_preview(struct rs_studio *st)
{
    if (!st) return;
    if (st->preview_glsl)
        (void)rs_studio_generate_glsl(&st->params, st->preview_buf, sizeof(st->preview_buf));
    else
        (void)rs_studio_generate_c23(&st->params, st->preview_buf, sizeof(st->preview_buf));
}

/* ---------- Undo Stack & Config Persistence ---------- */

static void studio_push_undo(struct rs_studio *st)
{
    st->undo_stack[st->undo_head] = st->params;
    st->undo_head = (st->undo_head + 1) % RS_STUDIO_UNDO_CAP;
    if (st->undo_count < RS_STUDIO_UNDO_CAP)
        st->undo_count++;
}

static void studio_maybe_push_undo(struct rs_studio *st, int row)
{
    if (st->last_edit_row != row || st->last_edit_age > 0.75f)
        studio_push_undo(st);
    st->last_edit_row = row;
    st->last_edit_age = 0.0f;
}

struct studio_cfg_field { const char *key; bool is_int; size_t offset; };

static const struct studio_cfg_field k_cfg_fields[] = {
    {"paint_preset", true,  offsetof(struct rs_studio_params, paint_preset)},  {"paint_r", false, offsetof(struct rs_studio_params, paint_rgb[0])},
    {"paint_g",      false, offsetof(struct rs_studio_params, paint_rgb[1])},  {"paint_b", false, offsetof(struct rs_studio_params, paint_rgb[2])},
    {"metallic",     false, offsetof(struct rs_studio_params, metallic)},      {"roughness", false, offsetof(struct rs_studio_params, roughness)},
    {"trail_preset", true,  offsetof(struct rs_studio_params, trail_preset)},  {"trail_r", false, offsetof(struct rs_studio_params, trail_rgb[0])},
    {"trail_g",      false, offsetof(struct rs_studio_params, trail_rgb[1])},  {"trail_b", false, offsetof(struct rs_studio_params, trail_rgb[2])},
    {"trail_intensity", false, offsetof(struct rs_studio_params, trail_intensity)}, {"trail_always_on", false, offsetof(struct rs_studio_params, trail_always_on)},
    {"cloud_density", false, offsetof(struct rs_studio_params, cloud_density)}, {"cloud_shadow", false, offsetof(struct rs_studio_params, cloud_shadow)},
    {"haze_scale",   false, offsetof(struct rs_studio_params, haze_scale)},    {"tod_preset", true, offsetof(struct rs_studio_params, tod_preset)},
    {"sun_warmth",   false, offsetof(struct rs_studio_params, sun_warmth)},    {"thrust_scale", false, offsetof(struct rs_studio_params, thrust_scale)},
    {"roll_scale",   false, offsetof(struct rs_studio_params, roll_scale)},    {"pitch_scale", false, offsetof(struct rs_studio_params, pitch_scale)},
    {"ring_base_pts", true, offsetof(struct rs_studio_params, ring_base_pts)}, {"bullseye_mult", true, offsetof(struct rs_studio_params, bullseye_mult)},
    {"rival_speed_scale", false, offsetof(struct rs_studio_params, rival_speed_scale)}, {"rival_agility_scale", false, offsetof(struct rs_studio_params, rival_agility_scale)},
};

static bool studio_parse_cfg_line(struct rs_studio_params *p, const char *line)
{
    const char *eq = strchr(line, '=');
    if (!eq || eq == line) return false;
    size_t klen = (size_t)(eq - line);
    const char *val_str = eq + 1;
    size_t count = sizeof(k_cfg_fields) / sizeof(k_cfg_fields[0]);
    for (size_t i = 0; i < count; ++i) {
        if (strlen(k_cfg_fields[i].key) != klen ||
            strncmp(line, k_cfg_fields[i].key, klen) != 0)
            continue;
        char *dst = (char *)p + k_cfg_fields[i].offset;
        if (k_cfg_fields[i].is_int) {
            int iv = (int)strtol(val_str, NULL, 10);
            memcpy(dst, &iv, sizeof(iv));
        } else {
            float fv = strtof(val_str, NULL);
            memcpy(dst, &fv, sizeof(fv));
        }
        return true;
    }
    return false;
}

bool rs_studio_load(struct rs_studio *st)
{
    if (!st || !st->state_cfg_path[0]) return false;
    char buf[STUDIO_CFG_FILE_MAX];
    size_t len = 0;
    if (!studio_read_text_file(st->state_cfg_path, buf, sizeof(buf), &len))
        return false;
    struct rs_studio_params loaded = studio_default_params();
    int matched = 0;
    char *cur = buf;
    while (cur && *cur) {
        char *nl = strchr(cur, '\n');
        if (nl) *nl = '\0';
        if (cur[0] != '#' && studio_parse_cfg_line(&loaded, cur))
            matched++;
        cur = nl ? nl + 1 : NULL;
    }
    if (matched == 0) return false;
    studio_clamp_params(&loaded);
    st->params = loaded;
    st->overrides_active = true;
    st->dirty = false;
    studio_refresh_preview(st);
    return true;
}

static bool studio_write_cfg(const struct rs_studio *st)
{
    if (!st->state_cfg_path[0]) return false;
    char buf[2048];
    size_t pos = 0;
    int hdr = snprintf(buf, sizeof(buf), "# Z23 Redshift Live Creator Studio state\n");
    if (hdr <= 0) return false;
    pos = (size_t)hdr;
    size_t count = sizeof(k_cfg_fields) / sizeof(k_cfg_fields[0]);
    for (size_t i = 0; i < count; ++i) {
        const char *src = (const char *)&st->params + k_cfg_fields[i].offset;
        int n = 0;
        if (k_cfg_fields[i].is_int) {
            int iv = 0;
            memcpy(&iv, src, sizeof(iv));
            n = snprintf(buf + pos, sizeof(buf) - pos, "%s=%d\n", k_cfg_fields[i].key, iv);
        } else {
            float fv = 0.0f;
            memcpy(&fv, src, sizeof(fv));
            n = snprintf(buf + pos, sizeof(buf) - pos, "%s=%.4f\n", k_cfg_fields[i].key, (double)fv);
        }
        if (n <= 0 || pos + (size_t)n >= sizeof(buf)) return false;
        pos += (size_t)n;
    }
    return rs_live_write_file_atomic(st->state_cfg_path, buf, pos);
}

bool rs_studio_save(struct rs_studio *st)
{
    if (!st) return false;
    studio_clamp_params(&st->params);
    char gen_buf[RS_STUDIO_PREVIEW_CAP];
    bool glsl_ok = true;
    bool c23_ok = true;
    if (st->glsl_path[0]) {
        size_t glen = rs_studio_generate_glsl(&st->params, gen_buf, sizeof(gen_buf));
        glsl_ok = glen > 0 && rs_live_write_file_atomic(st->glsl_path, gen_buf, glen);
    }
    if (st->c23_path[0]) {
        size_t clen = rs_studio_generate_c23(&st->params, gen_buf, sizeof(gen_buf));
        c23_ok = clen > 0 && rs_live_write_file_atomic(st->c23_path, gen_buf, clen);
    }
    bool cfg_ok = studio_write_cfg(st);
    st->ai_last_glsl_ok = glsl_ok;
    st->ai_last_c23_ok = c23_ok;
    st->overrides_active = true;
    st->dirty = false;
    st->autosave_timer = 0.0f;
    st->save_count++;
    studio_refresh_preview(st);
    studio_copy_str(st->status_msg, sizeof(st->status_msg),
                    (glsl_ok && c23_ok && cfg_ok) ? "Saved GLSL + C23 + Studio state"
                                                  : "Saved with partial write warning");
    st->status_timer = 3.0f;
    return glsl_ok && c23_ok && cfg_ok;
}

bool rs_studio_undo(struct rs_studio *st)
{
    if (!st || st->undo_count <= 0) {
        if (st) {
            studio_copy_str(st->status_msg, sizeof(st->status_msg), "Nothing to undo");
            st->status_timer = 2.0f;
        }
        return false;
    }
    st->undo_head = (st->undo_head + RS_STUDIO_UNDO_CAP - 1) % RS_STUDIO_UNDO_CAP;
    st->undo_count--;
    st->params = st->undo_stack[st->undo_head];
    st->last_edit_row = -1;
    (void)rs_studio_save(st);
    studio_copy_str(st->status_msg, sizeof(st->status_msg), "Undid last Studio change");
    st->status_timer = 2.8f;
    return true;
}

void rs_studio_reset(struct rs_studio *st)
{
    if (!st) return;
    studio_push_undo(st);
    st->params = studio_default_params();
    st->last_edit_row = -1;
    (void)rs_studio_save(st);
    studio_copy_str(st->status_msg, sizeof(st->status_msg), "Reset to stock defaults");
    st->status_timer = 2.8f;
}

/* ---------- Init & Live Session Application ---------- */

static void studio_resolve_paths(struct rs_studio *st, const char *c23_path,
                                 const char *glsl_path, const char *live_dir)
{
    if (live_dir && live_dir[0])
        studio_copy_str(st->live_dir, sizeof(st->live_dir), live_dir);
    else if (glsl_path && glsl_path[0])
        studio_dirname(st->live_dir, sizeof(st->live_dir), glsl_path);
    else if (c23_path && c23_path[0])
        studio_dirname(st->live_dir, sizeof(st->live_dir), c23_path);
    else
        studio_copy_str(st->live_dir, sizeof(st->live_dir), "apps/skycombat/examples/live");

    if (c23_path && c23_path[0])
        studio_copy_str(st->c23_path, sizeof(st->c23_path), c23_path);
    else
        studio_path_join(st->c23_path, sizeof(st->c23_path), st->live_dir, "flight_rules.c");

    if (glsl_path && glsl_path[0])
        studio_copy_str(st->glsl_path, sizeof(st->glsl_path), glsl_path);
    else
        studio_path_join(st->glsl_path, sizeof(st->glsl_path), st->live_dir, "world_look.glsl");
}

void rs_studio_init(struct rs_studio *st, const char *c23_path,
                    const char *glsl_path, const char *live_dir)
{
    if (!st) return;
    memset(st, 0, sizeof(*st));
    st->params = studio_default_params();
    st->preview_glsl = true;
    st->dragging_row = -1;
    st->last_edit_row = -1;

    studio_resolve_paths(st, c23_path, glsl_path, live_dir);
    studio_path_join(st->state_cfg_path, sizeof(st->state_cfg_path), st->live_dir, "studio_state.cfg");
    studio_path_join(st->ai_cmd_path, sizeof(st->ai_cmd_path), st->live_dir, "ai_command.json");
    studio_path_join(st->ai_receipt_path, sizeof(st->ai_receipt_path), st->live_dir, "ai_last_edit.json");

    st->initialized = true;
    if (!rs_studio_load(st))
        studio_refresh_preview(st);
}

void rs_studio_open(struct rs_studio *st, bool open)
{
    if (!st) return;
    st->open = open;
    if (!open) st->dragging_row = -1;
}

void rs_studio_start_learn(struct rs_studio *st)
{
    if (!st) return;
    st->learn_active = true;
    st->open = true;
    st->learn_pulse = 0.0f;
    for (int i = 0; i < RS_STUDIO_LEARN_STEPS; ++i)
        st->learn_done[i] = false;
}

static void studio_apply_ring_score(const struct rs_studio_params *p, struct rs_session *s)
{
    if (!s->ring_just_cleared || s->crossed_ring_radius_m <= 0.01f) return;
    if (strcmp(s->ring_callout, "RING CLEARED!") != 0) return;

    float ratio = s->crossed_ring_offset_m / s->crossed_ring_radius_m;
    int speed_bonus = (s->pilot.speed > 48.0f) ? (int)((s->pilot.speed - 48.0f) * 5.0f) : 0;
    int base_pts = p->ring_base_pts + speed_bonus;
    int combo = s->combo > 0 ? s->combo : 1;
    int desired = 0;
    if (ratio < 0.35f) {
        desired = (base_pts * p->bullseye_mult) + (combo * 50);
        s->ring_burst_strength = 2.2f;
        s->ring_burst_rgb = rs_v3(1.00f, 0.82f, 0.18f);
        (void)snprintf(s->ring_callout, sizeof(s->ring_callout),
                       "BULLSEYE %dX! GOLDEN BURST", p->bullseye_mult);
    } else {
        desired = base_pts + (combo * 25);
        s->ring_burst_strength = 1.15f;
        s->ring_burst_rgb = rs_v3(0.35f, 0.95f, 0.60f);
        (void)snprintf(s->ring_callout, sizeof(s->ring_callout),
                       "RING CLEARED! (+%d)", desired);
    }
    s->score += (desired - s->last_ring_points);
    s->last_ring_points = desired;
}

void rs_studio_apply_to_session(const struct rs_studio *st, struct rs_session *s)
{
    if (!st || !s || !st->overrides_active) return;
    const struct rs_studio_params *p = &st->params;
    float sun_c[3], sky_z[3], sky_h[3], sun_t[3], cloud_t[3];
    studio_compute_sky_colors(p, sun_c, sky_z, sky_h, sun_t, cloud_t);
    s->live_rules_active = true;
    s->live_trail_rgb = rs_v3(p->trail_rgb[0], p->trail_rgb[1], p->trail_rgb[2]);
    s->live_trail_intensity = p->trail_intensity; s->live_trail_width = 1.15f; s->live_trail_always_on = p->trail_always_on;
    s->live_exhaust_rgb = rs_v3(0.55f, 0.54f, 0.52f); s->live_exhaust_intensity = 1.00f;
    s->live_boost_flame = s->boosting ? 1.45f : 0.35f;
    s->live_sun_warmth = p->sun_warmth; s->live_haze_scale = p->haze_scale;
    s->live_cloud_tint = rs_v3(cloud_t[0], cloud_t[1], cloud_t[2]);
    s->live_bloom_scale = 1.05f + 0.12f * fmaxf(0.0f, p->sun_warmth);
    s->live_roll_scale = p->roll_scale; s->live_pitch_scale = p->pitch_scale;
    s->live_thrust_scale = p->thrust_scale; s->live_boost_power_scale = studio_clampf(p->thrust_scale, 0.8f, 1.5f);
    s->live_rival_speed_scale = p->rival_speed_scale; s->live_rival_agility_scale = p->rival_agility_scale;
    if (!st->c23_module_active) studio_apply_ring_score(p, s);
}

/* ---------- AI Live Creation Bridge ---------- */

static bool studio_contains_ci(const char *hay, const char *needle)
{
    if (!hay || !needle || !needle[0]) return false;
    size_t nlen = strlen(needle);
    for (const char *p = hay; *p; ++p) {
        size_t i = 0;
        while (i < nlen && p[i] &&
               tolower((unsigned char)p[i]) == tolower((unsigned char)needle[i])) {
            ++i;
        }
        if (i == nlen) return true;
    }
    return false;
}

static void studio_append_summary(char *dst, size_t cap, const char *item)
{
    if (!dst || !item || !item[0]) return;
    if (dst[0]) studio_append_str(dst, cap, " | ");
    studio_append_str(dst, cap, item);
}

struct ai_kw_rule {
    const char *kw;
    int value;
};

static int ai_match_kw_table(const char *prompt, const struct ai_kw_rule *rules, size_t count)
{
    for (size_t i = 0; i < count; ++i) {
        if (studio_contains_ci(prompt, rules[i].kw))
            return rules[i].value;
    }
    return -1;
}

static bool ai_apply_paint(const char *prompt, struct rs_studio_params *p, char *sum, size_t cap)
{
    static const struct ai_kw_rule k_rules[] = {
        {"blue", 1}, {"royal", 1}, {"sapphire", 1}, {"stealth", 3}, {"black", 3},
        {"midnight", 3}, {"emerald", 4}, {"green", 4}, {"scarlet", 0}, {"crimson", 0},
    };
    bool changed = false;
    int preset = ai_match_kw_table(prompt, k_rules, sizeof(k_rules) / sizeof(k_rules[0]));
    if (preset < 0 && studio_contains_ci(prompt, "gold") && !studio_contains_ci(prompt, "sunset"))
        preset = 2;
    if (preset >= 0) { studio_apply_paint_preset(p, preset); changed = true; }
    if (studio_contains_ci(prompt, "metallic") || studio_contains_ci(prompt, "chrome")) {
        p->metallic = fmaxf(p->metallic, 0.72f);
        p->roughness = fminf(p->roughness, 0.18f);
        changed = true;
    }
    if (changed) {
        char item[64];
        (void)snprintf(item, sizeof(item), "Paint: %s", k_paint_presets[p->paint_preset].name);
        studio_append_summary(sum, cap, item);
    }
    return changed;
}

static bool ai_apply_weather(const char *prompt, struct rs_studio_params *p, char *sum, size_t cap)
{
    static const struct ai_kw_rule k_tod[] = {
        {"sunset", 1}, {"dusk", 1}, {"dawn", 2}, {"morning", 2}, {"alpine", 2},
        {"twilight", 3}, {"amber", 3}, {"daylight", 0}, {"noon", 0},
    };
    bool changed = false;
    int tod = ai_match_kw_table(prompt, k_tod, sizeof(k_tod) / sizeof(k_tod[0]));
    if (tod >= 0) { studio_apply_tod_preset(p, tod); changed = true; }
    if (studio_contains_ci(prompt, "hazy") || studio_contains_ci(prompt, "fog")) {
        p->haze_scale = 1.85f; p->cloud_density = 1.45f; changed = true;
    } else if (studio_contains_ci(prompt, "clear") || studio_contains_ci(prompt, "crisp")) {
        p->haze_scale = 0.65f; p->cloud_density = 0.70f; changed = true;
    }
    if (changed) {
        char item[64];
        (void)snprintf(item, sizeof(item), "Weather: %s", k_tod_presets[p->tod_preset].name);
        studio_append_summary(sum, cap, item);
    }
    return changed;
}

static bool ai_apply_trails(const char *prompt, struct rs_studio_params *p, char *sum, size_t cap)
{
    static const struct ai_kw_rule k_tr[] = {
        {"cyan", 1}, {"neon", 1}, {"crimson", 3}, {"flame", 3}, {"solar", 2}, {"emerald trail", 4},
    };
    int tr = ai_match_kw_table(prompt, k_tr, sizeof(k_tr) / sizeof(k_tr[0]));
    if (tr < 0) return false;
    studio_apply_trail_preset(p, tr);
    p->trail_intensity = (tr == 3) ? 2.2f : 2.0f;
    p->trail_always_on = (tr == 3) ? 0.70f : 0.65f;
    char item[64];
    (void)snprintf(item, sizeof(item), "Trails: %s", k_trail_presets[p->trail_preset].name);
    studio_append_summary(sum, cap, item);
    return true;
}

static bool ai_apply_scoring(const char *prompt, struct rs_studio_params *p, char *sum, size_t cap)
{
    static const struct ai_kw_rule k_sc[] = {
        {"quintuple", 5}, {"5x", 5}, {"quadruple", 4}, {"4x", 4},
        {"triple", 3}, {"3x", 3}, {"double", 2}, {"2x", 2},
    };
    bool changed = false;
    int mult = ai_match_kw_table(prompt, k_sc, sizeof(k_sc) / sizeof(k_sc[0]));
    if (mult > 0) { p->bullseye_mult = mult; changed = true; }
    if (studio_contains_ci(prompt, "jackpot") || studio_contains_ci(prompt, "high score")) {
        p->ring_base_pts = 500; changed = true;
    }
    if (changed) {
        char item[64];
        (void)snprintf(item, sizeof(item), "Scoring: %dX Bullseye", p->bullseye_mult);
        studio_append_summary(sum, cap, item);
    }
    return changed;
}

static bool ai_apply_flight(const char *prompt, struct rs_studio_params *p, char *sum, size_t cap)
{
    if (studio_contains_ci(prompt, "turbo") || studio_contains_ci(prompt, "fast") ||
        studio_contains_ci(prompt, "afterburner")) {
        p->thrust_scale = 1.35f; p->roll_scale = 1.25f; p->pitch_scale = 1.20f;
        studio_append_summary(sum, cap, "Flight: Turbo Boost");
        return true;
    }
    if (studio_contains_ci(prompt, "agile") || studio_contains_ci(prompt, "acrobatic")) {
        p->roll_scale = 1.45f; p->pitch_scale = 1.40f;
        studio_append_summary(sum, cap, "Flight: Acrobatic");
        return true;
    }
    if (studio_contains_ci(prompt, "calm") || studio_contains_ci(prompt, "slow")) {
        p->thrust_scale = 0.80f; p->rival_speed_scale = 0.80f;
        studio_append_summary(sum, cap, "Flight: Calm Cruise");
        return true;
    }
    return false;
}

static void studio_json_escape(const char *src, char *dst, size_t cap)
{
    size_t out = 0;
    for (size_t i = 0; src && src[i] && out + 2u < cap; ++i) {
        char c = src[i];
        if (c == '"' || c == '\\') {
            dst[out++] = '\\';
            dst[out++] = c;
        } else if ((unsigned char)c >= 0x20u) {
            dst[out++] = c;
        }
    }
    if (cap > 0) dst[out] = '\0';
}

static void studio_write_ai_receipt(const struct rs_studio *st)
{
    if (!st->ai_receipt_path[0]) return;
    char esc_prompt[512];
    char esc_summary[512];
    studio_json_escape(st->ai_last_prompt, esc_prompt, sizeof(esc_prompt));
    studio_json_escape(st->ai_last_summary, esc_summary, sizeof(esc_summary));
    char json[2048];
    int n = snprintf(
        json, sizeof(json),
        "{\n"
        "  \"generation\": %" PRIu64 ",\n"
        "  \"prompt\": \"%s\",\n"
        "  \"summary\": \"%s\",\n"
        "  \"paint_preset\": \"%s\",\n"
        "  \"tod_preset\": \"%s\",\n"
        "  \"bullseye_mult\": %d,\n"
        "  \"glsl_written\": %s,\n"
        "  \"c23_written\": %s\n"
        "}\n",
        st->ai_generation, esc_prompt, esc_summary,
        k_paint_presets[st->params.paint_preset].name,
        k_tod_presets[st->params.tod_preset].name,
        st->params.bullseye_mult,
        st->ai_last_glsl_ok ? "true" : "false",
        st->ai_last_c23_ok ? "true" : "false");
    if (n > 0 && (size_t)n < sizeof(json))
        (void)rs_live_write_file_atomic(st->ai_receipt_path, json, (size_t)n);
}

bool rs_studio_apply_ai_prompt(struct rs_studio *st, const char *prompt)
{
    if (!st || !prompt || !prompt[0]) return false;
    struct rs_studio_params next = st->params;
    char summary[256] = {0};
    bool any = false;
    any |= ai_apply_paint(prompt, &next, summary, sizeof(summary));
    any |= ai_apply_weather(prompt, &next, summary, sizeof(summary));
    any |= ai_apply_trails(prompt, &next, summary, sizeof(summary));
    any |= ai_apply_scoring(prompt, &next, summary, sizeof(summary));
    any |= ai_apply_flight(prompt, &next, summary, sizeof(summary));

    if (!any) {
        studio_apply_paint_preset(&next, 1);
        studio_apply_tod_preset(&next, 1);
        next.bullseye_mult = 3;
        studio_copy_str(summary, sizeof(summary),
                        "Paint: Metallic Royal Blue | Weather: Golden Sunset | Scoring: 3X Bullseye");
    }

    studio_push_undo(st);
    studio_clamp_params(&next);
    st->params = next;
    st->last_edit_row = -1;
    st->ai_generation++;
    studio_copy_str(st->ai_last_prompt, sizeof(st->ai_last_prompt), prompt);
    studio_copy_str(st->ai_last_summary, sizeof(st->ai_last_summary), summary);
    st->ai_toast_timer = 10.0f;

    bool saved = rs_studio_save(st);
    studio_write_ai_receipt(st);
    return saved;
}

static bool studio_is_json_sep(char c)
{
    return c == ' ' || c == '\t' || c == ':' || c == '\r' || c == '\n';
}

static bool studio_extract_json_str(const char *json, const char *key,
                                    char *out, size_t cap)
{
    char pat[64];
    (void)snprintf(pat, sizeof(pat), "\"%s\"", key);
    const char *p = strstr(json, pat);
    if (!p) return false;
    p += strlen(pat);
    while (*p && studio_is_json_sep(*p)) ++p;
    if (*p != '"') return false;
    ++p;
    size_t n = 0;
    while (*p && *p != '"' && n + 1u < cap) {
        if (*p == '\\' && p[1]) ++p;
        out[n++] = *p++;
    }
    out[n] = '\0';
    return n > 0;
}

bool rs_studio_poll_ai_command(struct rs_studio *st)
{
    if (!st || !st->ai_cmd_path[0]) return false;
    char raw[STUDIO_AI_FILE_MAX];
    size_t len = 0;
    if (!studio_read_text_file(st->ai_cmd_path, raw, sizeof(raw), &len))
        return false;
    uint64_t hash = studio_fnv1a(raw, len);
    if (hash == st->last_ai_cmd_hash) return false;
    st->last_ai_cmd_hash = hash;

    char action[32] = {0};
    if (studio_extract_json_str(raw, "action", action, sizeof(action))) {
        if (strcmp(action, "undo") == 0) return rs_studio_undo(st);
        if (strcmp(action, "reset") == 0) {
            rs_studio_reset(st);
            return true;
        }
    }
    char prompt[256] = {0};
    if (studio_extract_json_str(raw, "prompt", prompt, sizeof(prompt)))
        return rs_studio_apply_ai_prompt(st, prompt);
    if (raw[0] != '{')
        return rs_studio_apply_ai_prompt(st, raw);
    return false;
}

/* ---------- Table-Driven Row Value Helpers ---------- */

static float row_get_value(const struct rs_studio_params *p, int row)
{
    const struct studio_row_desc *d = &k_rows[row];
    const char *src = (const char *)p + d->offset;
    if (d->kind == ROW_FLOAT) {
        float fv = 0.0f;
        memcpy(&fv, src, sizeof(fv));
        return fv;
    }
    int iv = 0;
    memcpy(&iv, src, sizeof(iv));
    return (float)iv;
}

static float row_get_norm(const struct rs_studio_params *p, int row)
{
    const struct studio_row_desc *d = &k_rows[row];
    float span = d->max_v - d->min_v;
    if (span <= 1e-5f) return 0.0f;
    return studio_clampf((row_get_value(p, row) - d->min_v) / span, 0.0f, 1.0f);
}

static void row_commit_edit(struct rs_studio *st, bool immediate_save)
{
    studio_clamp_params(&st->params);
    st->overrides_active = true;
    st->dirty = true;
    studio_refresh_preview(st);
    if (immediate_save) (void)rs_studio_save(st);
    else st->autosave_timer = 0.22f;
}

static void row_step(struct rs_studio *st, int row, int dir)
{
    if (row < 0 || row >= RS_STUDIO_ROW_COUNT || dir == 0) return;
    studio_maybe_push_undo(st, row);
    const struct studio_row_desc *d = &k_rows[row];
    char *dst = (char *)&st->params + d->offset;
    if (d->kind == ROW_PRESET_PAINT) {
        studio_apply_paint_preset(&st->params, (st->params.paint_preset + dir + RS_STUDIO_PAINT_COUNT) % RS_STUDIO_PAINT_COUNT);
        row_commit_edit(st, true);
    } else if (d->kind == ROW_PRESET_TRAIL) {
        studio_apply_trail_preset(&st->params, (st->params.trail_preset + dir + RS_STUDIO_TRAIL_COUNT) % RS_STUDIO_TRAIL_COUNT);
        row_commit_edit(st, true);
    } else if (d->kind == ROW_PRESET_TOD) {
        studio_apply_tod_preset(&st->params, (st->params.tod_preset + dir + RS_STUDIO_TOD_COUNT) % RS_STUDIO_TOD_COUNT);
        row_commit_edit(st, true);
    } else if (d->kind == ROW_INT) {
        int iv = 0; memcpy(&iv, dst, sizeof(iv));
        iv = studio_clampi(iv + dir * (int)d->step, (int)d->min_v, (int)d->max_v);
        memcpy(dst, &iv, sizeof(iv));
        row_commit_edit(st, false);
    } else {
        float fv = 0.0f; memcpy(&fv, dst, sizeof(fv));
        fv = studio_clampf(fv + (float)dir * d->step, d->min_v, d->max_v);
        memcpy(dst, &fv, sizeof(fv));
        row_commit_edit(st, false);
    }
}

static void row_set_norm(struct rs_studio *st, int row, float norm)
{
    if (row < 0 || row >= RS_STUDIO_ROW_COUNT) return;
    const struct studio_row_desc *d = &k_rows[row];
    if (d->kind != ROW_FLOAT && d->kind != ROW_INT) return;
    studio_maybe_push_undo(st, row);
    float raw = d->min_v + studio_clampf(norm, 0.0f, 1.0f) * (d->max_v - d->min_v);
    float snapped = studio_clampf(d->min_v + roundf((raw - d->min_v) / d->step) * d->step, d->min_v, d->max_v);
    char *dst = (char *)&st->params + d->offset;
    if (d->kind == ROW_INT) { int iv = (int)lroundf(snapped); memcpy(dst, &iv, sizeof(iv)); }
    else { memcpy(dst, &snapped, sizeof(snapped)); }
    row_commit_edit(st, false);
}

static void row_format_value(const struct rs_studio_params *p, int row, char *out, size_t cap)
{
    const struct studio_row_desc *d = &k_rows[row];
    if (d->kind == ROW_PRESET_PAINT) studio_copy_str(out, cap, k_paint_presets[p->paint_preset].name);
    else if (d->kind == ROW_PRESET_TRAIL) studio_copy_str(out, cap, k_trail_presets[p->trail_preset].name);
    else if (d->kind == ROW_PRESET_TOD) studio_copy_str(out, cap, k_tod_presets[p->tod_preset].name);
    else if (d->kind == ROW_INT) (void)snprintf(out, cap, "%d%s", (int)row_get_value(p, row), d->suffix);
    else (void)snprintf(out, cap, "%.2f%s", (double)row_get_value(p, row), d->suffix);
}

static bool row_swatch_color(const struct rs_studio_params *p, int row, Color *out)
{
    const float *rgb = NULL;
    if (k_rows[row].kind == ROW_PRESET_PAINT) rgb = p->paint_rgb;
    else if (k_rows[row].kind == ROW_PRESET_TRAIL) rgb = p->trail_rgb;
    else if (k_rows[row].kind == ROW_PRESET_TOD) rgb = k_tod_presets[p->tod_preset].sky_hor;
    if (!rgb) return false;
    out->r = (unsigned char)studio_clampi((int)(rgb[0] * 255.0f), 0, 255);
    out->g = (unsigned char)studio_clampi((int)(rgb[1] * 255.0f), 0, 255);
    out->b = (unsigned char)studio_clampi((int)(rgb[2] * 255.0f), 0, 255);
    out->a = 255;
    return true;
}

/* ---------- Shared Layout Geometry ---------- */

struct studio_layout {
    Rectangle panel, toolbar[5], list_area, code_area, tab_glsl, tab_c23;
    float row_h, ctrl_x, ctrl_w, sz;
};

static struct studio_layout studio_calc_layout(int width, int height)
{
    struct studio_layout ly = {0};
    ly.sz = fmaxf(13.0f, fminf(17.0f, (float)height / 54.0f));
    float pw = studio_clampf((float)width * 0.36f, 400.0f, 580.0f);
    if (pw > (float)width - 32.0f) pw = fmaxf(280.0f, (float)width - 32.0f);
    float ph = fmaxf(440.0f, (float)height - 32.0f);
    ly.panel = (Rectangle){16.0f, 16.0f, pw, ph};
    float pad = 12.0f, bx = ly.panel.x + pad, by = ly.panel.y + 38.0f;
    float bw = (pw - pad * 2.0f - 24.0f) / 5.0f;
    for (int i = 0; i < 5; ++i)
        ly.toolbar[i] = (Rectangle){bx + (float)i * (bw + 6.0f), by, bw, 26.0f};
    float list_y = by + 34.0f, code_h = studio_clampf(ph * 0.31f, 145.0f, 250.0f);
    float list_h = ph - (list_y - ly.panel.y) - code_h - 38.0f;
    ly.list_area = (Rectangle){bx, list_y, pw - pad * 2.0f, fmaxf(180.0f, list_h)};
    ly.row_h = ly.list_area.height / (float)STUDIO_VISIBLE_ROWS;
    ly.ctrl_x = ly.list_area.x + ly.list_area.width * 0.43f;
    ly.ctrl_w = ly.list_area.width * 0.55f;
    ly.code_area = (Rectangle){bx, ly.list_area.y + ly.list_area.height + 8.0f, pw - pad * 2.0f, code_h};
    ly.tab_glsl = (Rectangle){ly.code_area.x + 8.0f, ly.code_area.y + 6.0f, 132.0f, 22.0f};
    ly.tab_c23 = (Rectangle){ly.code_area.x + 146.0f, ly.code_area.y + 6.0f, 120.0f, 22.0f};
    return ly;
}

static void studio_keep_selected_visible(struct rs_studio *st)
{
    st->selected_row = studio_clampi(st->selected_row, 0, RS_STUDIO_ROW_COUNT - 1);
    if (st->selected_row < st->scroll_top) st->scroll_top = st->selected_row;
    if (st->selected_row >= st->scroll_top + STUDIO_VISIBLE_ROWS)
        st->scroll_top = st->selected_row - STUDIO_VISIBLE_ROWS + 1;
    st->scroll_top = studio_clampi(st->scroll_top, 0, RS_STUDIO_ROW_COUNT - STUDIO_VISIBLE_ROWS);
}

/* ---------- Input Handling ---------- */

static void studio_handle_toolbar_click(struct rs_studio *st, const struct studio_layout *ly, Vector2 mouse)
{
    if (!IsMouseButtonPressed(MOUSE_BUTTON_LEFT)) return;
    if (CheckCollisionPointRec(mouse, ly->toolbar[0])) (void)rs_studio_save(st);
    else if (CheckCollisionPointRec(mouse, ly->toolbar[1])) (void)rs_studio_undo(st);
    else if (CheckCollisionPointRec(mouse, ly->toolbar[2])) rs_studio_reset(st);
    else if (CheckCollisionPointRec(mouse, ly->toolbar[3])) (void)rs_studio_apply_ai_prompt(st, k_showcase_ai_prompt);
    else if (CheckCollisionPointRec(mouse, ly->toolbar[4])) rs_studio_open(st, false);
    else if (CheckCollisionPointRec(mouse, ly->tab_glsl)) { st->preview_glsl = true; studio_refresh_preview(st); }
    else if (CheckCollisionPointRec(mouse, ly->tab_c23)) { st->preview_glsl = false; studio_refresh_preview(st); }
}

static void studio_handle_row_click(struct rs_studio *st, const struct studio_layout *ly, Vector2 mouse, int row)
{
    st->selected_row = row;
    if (mouse.x < ly->ctrl_x) return;
    const struct studio_row_desc *d = &k_rows[row];
    if (d->kind == ROW_FLOAT || d->kind == ROW_INT) {
        st->dragging_row = row;
        row_set_norm(st, row, (mouse.x - ly->ctrl_x) / fmaxf(1.0f, ly->ctrl_w - 64.0f));
    } else {
        row_step(st, row, mouse.x < (ly->ctrl_x + ly->ctrl_w * 0.5f) ? -1 : 1);
    }
}

static void studio_handle_row_input(struct rs_studio *st, const struct studio_layout *ly, Vector2 mouse)
{
    if (CheckCollisionPointRec(mouse, ly->list_area)) {
        float wheel = GetMouseWheelMove();
        if (wheel != 0.0f)
            st->scroll_top = studio_clampi(st->scroll_top - (wheel > 0.0f ? 1 : -1), 0, RS_STUDIO_ROW_COUNT - STUDIO_VISIBLE_ROWS);
        if (IsMouseButtonPressed(MOUSE_BUTTON_LEFT)) {
            int row = st->scroll_top + (int)((mouse.y - ly->list_area.y) / fmaxf(1.0f, ly->row_h));
            if (row >= 0 && row < RS_STUDIO_ROW_COUNT) studio_handle_row_click(st, ly, mouse, row);
        }
    }
    if (st->dragging_row >= 0) {
        if (IsMouseButtonDown(MOUSE_BUTTON_LEFT))
            row_set_norm(st, st->dragging_row, (mouse.x - ly->ctrl_x) / fmaxf(1.0f, ly->ctrl_w - 64.0f));
        else
            st->dragging_row = -1;
    }
}

static void studio_handle_keys(struct rs_studio *st)
{
    if (IsKeyPressed(KEY_UP)) { st->selected_row = (st->selected_row + RS_STUDIO_ROW_COUNT - 1) % RS_STUDIO_ROW_COUNT; studio_keep_selected_visible(st); }
    else if (IsKeyPressed(KEY_DOWN)) { st->selected_row = (st->selected_row + 1) % RS_STUDIO_ROW_COUNT; studio_keep_selected_visible(st); }
    if (IsKeyPressed(KEY_LEFT) || IsKeyPressedRepeat(KEY_LEFT)) row_step(st, st->selected_row, -1);
    else if (IsKeyPressed(KEY_RIGHT) || IsKeyPressedRepeat(KEY_RIGHT)) row_step(st, st->selected_row, 1);
    if (IsKeyPressed(KEY_S)) (void)rs_studio_save(st);
    if (IsKeyPressed(KEY_Z)) (void)rs_studio_undo(st);
    if (IsKeyPressed(KEY_ZERO)) rs_studio_reset(st);
    if (IsKeyPressed(KEY_V)) { st->preview_glsl = !st->preview_glsl; studio_refresh_preview(st); }
}

static void studio_update_learn(struct rs_studio *st, const struct rs_session *s, float dt)
{
    if (!st->learn_active) return;
    st->learn_pulse += dt * 3.2f;
    if (st->params.paint_preset != 0 || st->external_look_reloads > 0) st->learn_done[0] = true;
    if (st->params.tod_preset == 1 || st->params.sun_warmth > 0.45f) st->learn_done[1] = true;
    if (st->params.bullseye_mult >= 3 || st->external_c23_reloads > 0) st->learn_done[2] = true;
    if (s && s->manual && (s->ring_just_cleared || s->rings_cleared > st->last_rings_cleared)) st->learn_done[3] = true;
}

static void studio_step_timers(struct rs_studio *st, float dt)
{
    st->last_edit_age += dt;
    if (st->status_timer > 0.0f) st->status_timer = fmaxf(0.0f, st->status_timer - dt);
    if (st->ai_toast_timer > 0.0f) st->ai_toast_timer = fmaxf(0.0f, st->ai_toast_timer - dt);
    st->ai_poll_accum += dt;
    if (st->ai_poll_accum >= 0.20f) { st->ai_poll_accum = 0.0f; (void)rs_studio_poll_ai_command(st); }
    if (st->autosave_timer > 0.0f) {
        st->autosave_timer -= dt;
        if (st->autosave_timer <= 0.0f) (void)rs_studio_save(st);
    }
}

void rs_studio_update(struct rs_studio *st, struct rs_session *s, int width, int height)
{
    if (!st || !st->initialized) return;
    float dt = GetFrameTime();
    if (dt <= 0.0f || dt > 0.25f) dt = 1.0f / 60.0f;

    studio_step_timers(st, dt);
    if (IsKeyPressed(KEY_F4))
        (void)rs_studio_apply_ai_prompt(st, k_showcase_ai_prompt);
    if (!st->open && st->ai_toast_timer > 0.0f && IsKeyPressed(KEY_Z))
        (void)rs_studio_undo(st);

    if (st->open) {
        struct studio_layout ly = studio_calc_layout(width, height);
        Vector2 mouse = GetMousePosition();
        studio_handle_toolbar_click(st, &ly, mouse);
        studio_handle_row_input(st, &ly, mouse);
        studio_handle_keys(st);
    }
    studio_update_learn(st, s, dt);
    if (s) {
        rs_studio_apply_to_session(st, s);
        st->last_rings_cleared = s->rings_cleared;
    }
}

/* ---------- Studio Panel Rendering ---------- */

static void draw_toolbar(const struct rs_studio *st, const struct studio_layout *ly)
{
    static const char *const k_labels[5] = {
        "[S] Save", "[Z] Undo", "[0] Reset", "[F4] AI", "[F2] Hide"
    };
    Vector2 mouse = GetMousePosition();
    for (int i = 0; i < 5; ++i) {
        bool hot = CheckCollisionPointRec(mouse, ly->toolbar[i]);
        Color bg = (i == 3) ? (Color){26, 62, 88, 225} : (Color){22, 32, 48, 220};
        if (i == 0 && st->dirty) bg = (Color){22, 74, 62, 235};
        if (hot) bg = (Color){44, 72, 102, 240};
        Color border = (i == 3) ? (Color){92, 212, 255, 220} : (Color){84, 128, 168, 170};
        DrawRectangleRounded(ly->toolbar[i], 0.25f, 6, bg);
        DrawRectangleRoundedLinesEx(ly->toolbar[i], 0.25f, 6, 1.0f, border);
        float tw = rs_ui_measure_text(k_labels[i], ly->sz * 0.80f, true);
        float tx = ly->toolbar[i].x + (ly->toolbar[i].width - tw) * 0.5f;
        float ty = ly->toolbar[i].y + (ly->toolbar[i].height - ly->sz * 0.80f) * 0.5f;
        rs_ui_draw_text_shadow(k_labels[i], tx, ty, ly->sz * 0.80f, RAYWHITE, true);
    }
}

static void draw_row_slider(const struct rs_studio *st, const struct studio_layout *ly,
                            int row, float ry, bool selected)
{
    float track_w = fmaxf(60.0f, ly->ctrl_w - 66.0f);
    float track_y = ry + ly->row_h * 0.5f - 4.0f;
    Rectangle track = {ly->ctrl_x, track_y, track_w, 8.0f};
    DrawRectangleRounded(track, 0.5f, 4, (Color){24, 34, 48, 230});
    float norm = row_get_norm(&st->params, row);
    Rectangle fill = {track.x, track.y, fmaxf(6.0f, track_w * norm), track.height};
    Color fill_col = selected ? (Color){92, 236, 198, 255} : (Color){74, 184, 238, 235};
    DrawRectangleRounded(fill, 0.5f, 4, fill_col);

    char val[32];
    row_format_value(&st->params, row, val, sizeof(val));
    rs_ui_draw_text_shadow(val, track.x + track_w + 8.0f,
                           ry + (ly->row_h - ly->sz * 0.84f) * 0.5f,
                           ly->sz * 0.84f, RAYWHITE, selected);
}

static void draw_row_preset(const struct rs_studio *st, const struct studio_layout *ly,
                            int row, float ry, bool selected)
{
    Rectangle pill = {ly->ctrl_x, ry + 3.0f, ly->ctrl_w, ly->row_h - 6.0f};
    Color bg = selected ? (Color){28, 52, 76, 235} : (Color){20, 30, 44, 210};
    DrawRectangleRounded(pill, 0.25f, 6, bg);
    DrawRectangleRoundedLinesEx(pill, 0.25f, 6, 1.0f,
                                selected ? (Color){92, 236, 198, 220} : (Color){68, 96, 128, 150});
    Color sw = WHITE;
    float text_x = pill.x + 16.0f;
    if (row_swatch_color(&st->params, row, &sw)) {
        DrawRectangleRounded((Rectangle){pill.x + 14.0f, ry + ly->row_h * 0.5f - 5.0f, 10.0f, 10.0f},
                             0.4f, 4, sw);
        text_x += 16.0f;
    }
    char val[48];
    row_format_value(&st->params, row, val, sizeof(val));
    float ty = ry + (ly->row_h - ly->sz * 0.84f) * 0.5f;
    rs_ui_draw_text_shadow("<", pill.x + 4.0f, ty, ly->sz * 0.84f, (Color){148, 206, 240, 255}, true);
    rs_ui_draw_text_shadow(val, text_x, ty, ly->sz * 0.84f, RAYWHITE, selected);
    rs_ui_draw_text_shadow(">", pill.x + pill.width - 13.0f, ty, ly->sz * 0.84f,
                           (Color){148, 206, 240, 255}, true);
}

static void draw_param_list(const struct rs_studio *st, const struct studio_layout *ly)
{
    for (int i = 0; i < STUDIO_VISIBLE_ROWS; ++i) {
        int row = st->scroll_top + i;
        if (row >= RS_STUDIO_ROW_COUNT) break;
        float ry = ly->list_area.y + (float)i * ly->row_h;
        bool sel = (row == st->selected_row);
        if (sel) {
            Rectangle hi = {ly->list_area.x, ry + 1.0f, ly->list_area.width, ly->row_h - 2.0f};
            DrawRectangleRounded(hi, 0.16f, 6, (Color){24, 52, 74, 185});
            DrawRectangle((int)hi.x, (int)hi.y + 3, 3, (int)hi.height - 6, (Color){88, 238, 198, 255});
        }
        float ty = ry + (ly->row_h - ly->sz * 0.88f) * 0.5f;
        rs_ui_draw_text_shadow(k_rows[row].label, ly->list_area.x + 8.0f, ty,
                               ly->sz * 0.88f, sel ? RAYWHITE : (Color){198, 214, 230, 255}, sel);
        if (k_rows[row].kind == ROW_FLOAT || k_rows[row].kind == ROW_INT)
            draw_row_slider(st, ly, row, ry, sel);
        else
            draw_row_preset(st, ly, row, ry, sel);
    }
    if ((int)RS_STUDIO_ROW_COUNT > (int)STUDIO_VISIBLE_ROWS) {
        float ratio = (float)st->scroll_top / (float)(RS_STUDIO_ROW_COUNT - STUDIO_VISIBLE_ROWS);
        float bar_h = ly->list_area.height * ((float)STUDIO_VISIBLE_ROWS / (float)RS_STUDIO_ROW_COUNT);
        float bar_y = ly->list_area.y + ratio * (ly->list_area.height - bar_h);
        DrawRectangleRounded((Rectangle){ly->list_area.x + ly->list_area.width - 3.0f, bar_y, 3.0f, bar_h},
                             0.5f, 4, (Color){92, 182, 224, 175});
    }
}

static Color studio_code_line_color(const char *line)
{
    if (strstr(line, "/*")) return (Color){124, 178, 152, 255};
    if (strstr(line, "void ") || strstr(line, "ZGM_EXPORT") || strstr(line, "#include"))
        return (Color){126, 206, 255, 255};
    if (strstr(line, "albedo") || strstr(line, "sunColor") || strstr(line, "ring_points") ||
        strstr(line, "trail_rgb"))
        return (Color){255, 224, 128, 255};
    return (Color){210, 224, 238, 255};
}

static const char *studio_skip_lines(const char *p, int count)
{
    for (int s = 0; s < count && p && *p; ++s) {
        const char *nl = strchr(p, '\n');
        p = nl ? nl + 1 : NULL;
    }
    return p;
}

static void draw_code_preview(const struct rs_studio *st, const struct studio_layout *ly)
{
    DrawRectangleRounded(ly->code_area, 0.08f, 8, (Color){8, 12, 18, 232});
    DrawRectangleRoundedLinesEx(ly->code_area, 0.08f, 8, 1.0f, (Color){62, 92, 124, 170});

    Color g_bg = st->preview_glsl ? (Color){28, 76, 98, 240} : (Color){18, 26, 38, 210};
    Color c_bg = !st->preview_glsl ? (Color){28, 76, 98, 240} : (Color){18, 26, 38, 210};
    DrawRectangleRounded(ly->tab_glsl, 0.25f, 6, g_bg);
    DrawRectangleRounded(ly->tab_c23, 0.25f, 6, c_bg);
    rs_ui_draw_text_shadow("world_look.glsl", ly->tab_glsl.x + 10.0f, ly->tab_glsl.y + 4.0f,
                           ly->sz * 0.78f, RAYWHITE, st->preview_glsl);
    rs_ui_draw_text_shadow("flight_rules.c", ly->tab_c23.x + 10.0f, ly->tab_c23.y + 4.0f,
                           ly->sz * 0.78f, RAYWHITE, !st->preview_glsl);
    rs_ui_draw_text_shadow("[V] Switch", ly->code_area.x + ly->code_area.width - 78.0f,
                           ly->tab_glsl.y + 4.0f, ly->sz * 0.76f, (Color){142, 184, 214, 255}, false);

    float line_sz = fmaxf(11.0f, ly->sz * 0.74f);
    float line_h = (ly->code_area.height - 38.0f) / (float)STUDIO_CODE_MAX_LINES;
    const char *p = studio_skip_lines(st->preview_buf, st->preview_glsl ? 3 : 8);
    for (int i = 0; i < STUDIO_CODE_MAX_LINES && p && *p; ++i) {
        char line[76];
        const char *nl = strchr(p, '\n');
        size_t len = nl ? (size_t)(nl - p) : strlen(p);
        if (len >= sizeof(line)) len = sizeof(line) - 1u;
        memcpy(line, p, len);
        line[len] = '\0';
        rs_ui_draw_text(line, ly->code_area.x + 10.0f,
                        ly->code_area.y + 32.0f + (float)i * line_h,
                        line_sz, studio_code_line_color(line), false);
        p = nl ? nl + 1 : NULL;
    }
}

static void draw_studio_panel(const struct rs_studio *st, int width, int height)
{
    struct studio_layout ly = studio_calc_layout(width, height);
    DrawRectangleRounded(ly.panel, 0.04f, 8, (Color){10, 15, 24, 224});
    DrawRectangleRoundedLinesEx(ly.panel, 0.04f, 8, 1.4f, (Color){82, 214, 188, 195});

    rs_ui_draw_text_shadow("LIVE CREATOR STUDIO", ly.panel.x + 14.0f, ly.panel.y + 10.0f,
                           ly.sz * 1.12f, (Color){98, 242, 206, 255}, true);
    if (st->status_timer > 0.0f && st->status_msg[0]) {
        float sw = rs_ui_measure_text(st->status_msg, ly.sz * 0.78f, false);
        rs_ui_draw_text_shadow(st->status_msg, ly.panel.x + ly.panel.width - sw - 14.0f,
                               ly.panel.y + 13.0f, ly.sz * 0.78f, (Color){255, 224, 128, 255}, false);
    }

    draw_toolbar(st, &ly);
    draw_param_list(st, &ly);
    draw_code_preview(st, &ly);

    rs_ui_draw_text_shadow("Up/Down: Row   Left/Right: Edit   [V] Code   [F4] AI   [Tab] Fly",
                           ly.panel.x + 12.0f, ly.panel.y + ly.panel.height - 20.0f,
                           ly.sz * 0.74f, (Color){160, 184, 208, 255}, false);
}

/* ---------- Guided LEARN Overlay Rendering ---------- */

static void draw_learn_step(float x, float y, float w, float sz,
                            int idx, const char *title, bool done, bool active, float pulse)
{
    Color bg = done ? (Color){18, 62, 48, 210}
                    : (active ? (Color){26, 48, 76, 225} : (Color){14, 20, 32, 190});
    Rectangle r = {x, y, w, sz * 1.72f};
    DrawRectangleRounded(r, 0.22f, 6, bg);
    if (active) {
        float a = 0.55f + 0.35f * sinf(pulse);
        DrawRectangleRoundedLinesEx(r, 0.22f, 6, 1.3f, Fade((Color){96, 232, 255, 255}, a));
    }
    const char *badge = done ? "[OK]" : (active ? ">>" : "[ ]");
    Color bcol = done ? (Color){112, 248, 178, 255}
                      : (active ? (Color){255, 216, 108, 255} : (Color){132, 152, 176, 255});
    float ty = y + (r.height - sz * 0.88f) * 0.5f;
    rs_ui_draw_text_shadow(badge, x + 10.0f, ty, sz * 0.88f, bcol, true);
    char line[96];
    (void)snprintf(line, sizeof(line), "%d. %s", idx + 1, title);
    rs_ui_draw_text_shadow(line, x + 10.0f + sz * 2.45f, ty,
                           sz * 0.88f, done ? (Color){174, 250, 212, 255} : RAYWHITE, active || done);
}

void rs_studio_draw_learn(const struct rs_studio *st, const struct rs_session *s,
                          int width, int height)
{
    (void)s;
    if (!st || !st->learn_active) return;
    static const char *const k_steps[RS_STUDIO_LEARN_STEPS] = {
        "Repaint aircraft (try Metallic Royal Blue)",
        "Shift weather to Golden Sunset",
        "Boost ring scoring to 3X Bullseye",
        "Press [Tab] to fly manually through a ring!",
    };
    float sz = fmaxf(13.0f, fminf(16.0f, (float)height / 54.0f));
    struct studio_layout ly = studio_calc_layout(width, height);
    float x = st->open ? (ly.panel.x + ly.panel.width + 16.0f) : 18.0f;
    float w = studio_clampf((float)width * 0.29f, 310.0f, 430.0f);
    if (x + w > (float)width - 16.0f) w = fmaxf(240.0f, (float)width - x - 16.0f);

    int done_count = 0;
    int next_idx = -1;
    for (int i = 0; i < RS_STUDIO_LEARN_STEPS; ++i) {
        if (st->learn_done[i]) done_count++;
        else if (next_idx < 0) next_idx = i;
    }

    float step_h = sz * 1.92f;
    float h = 44.0f + step_h * (float)RS_STUDIO_LEARN_STEPS + (done_count == 4 ? 26.0f : 8.0f);
    Rectangle box = {x, 16.0f, w, h};
    DrawRectangleRounded(box, 0.08f, 8, (Color){10, 16, 26, 220});
    DrawRectangleRoundedLinesEx(box, 0.08f, 8, 1.3f, (Color){94, 224, 255, 200});

    char hdr[64];
    (void)snprintf(hdr, sizeof(hdr), "GUIDED LEARN  (%d / 4)", done_count);
    rs_ui_draw_text_shadow(hdr, x + 12.0f, 26.0f, sz * 1.04f, (Color){114, 236, 255, 255}, true);
    for (int i = 0; i < RS_STUDIO_LEARN_STEPS; ++i) {
        draw_learn_step(x + 10.0f, 52.0f + (float)i * step_h, w - 20.0f, sz,
                        i, k_steps[i], st->learn_done[i], i == next_idx, st->learn_pulse);
    }
    if (done_count == RS_STUDIO_LEARN_STEPS) {
        rs_ui_draw_text_shadow("ALL STEPS COMPLETE - LIVE CREATOR UNLOCKED!",
                               x + 12.0f, box.y + box.height - 24.0f,
                               sz * 0.84f, (Color){120, 252, 186, 255}, true);
    }
}

/* ---------- AI Live Creation Applied Toast ---------- */

void rs_studio_draw_ai_toast(const struct rs_studio *st, int width, int height)
{
    if (!st || st->ai_toast_timer <= 0.0f || !st->ai_last_summary[0]) return;
    float alpha = studio_clampf(st->ai_toast_timer / 0.8f, 0.0f, 1.0f);
    float sz = fmaxf(13.0f, fminf(16.0f, (float)height / 54.0f));
    struct studio_layout ly = studio_calc_layout(width, height);
    float left = st->open ? (ly.panel.x + ly.panel.width + 16.0f) : 24.0f;
    float w = studio_clampf((float)width - left - 24.0f, 360.0f, 680.0f);
    float h = sz * 6.8f;
    float x = st->open ? left : ((float)width - w) * 0.5f;
    float y = (float)height - h - 22.0f;

    Rectangle box = {x, y, w, h};
    DrawRectangleRounded(box, 0.10f, 8, Fade((Color){12, 18, 30, 236}, alpha));
    DrawRectangleRoundedLinesEx(box, 0.10f, 8, 1.6f, Fade((Color){106, 232, 255, 255}, alpha));
    DrawRectangleRounded((Rectangle){x + 4.0f, y + 10.0f, 4.0f, h - 20.0f},
                         0.5f, 4, Fade((Color){255, 208, 96, 255}, alpha));

    char title[80];
    (void)snprintf(title, sizeof(title), "AI LIVE CREATION APPLIED   (Gen #%" PRIu64 ")",
                   st->ai_generation);
    rs_ui_draw_text_shadow(title, x + 18.0f, y + 10.0f, sz * 1.02f,
                           Fade((Color){114, 238, 255, 255}, alpha), true);

    char quoted[96];
    (void)snprintf(quoted, sizeof(quoted), "\"%.84s%s\"", st->ai_last_prompt,
                   strlen(st->ai_last_prompt) > 84u ? "..." : "");
    rs_ui_draw_text_shadow(quoted, x + 18.0f, y + 10.0f + sz * 1.45f, sz * 0.86f,
                           Fade((Color){214, 224, 236, 255}, alpha), false);
    rs_ui_draw_text_shadow(st->ai_last_summary, x + 18.0f, y + 10.0f + sz * 2.85f, sz * 0.92f,
                           Fade((Color){255, 224, 128, 255}, alpha), true);

    const char *status = (st->ai_last_glsl_ok && st->ai_last_c23_ok)
                             ? "world_look.glsl + flight_rules.c updated live   |   [Z] Undo AI Edit"
                             : "Live Studio params applied   |   [Z] Undo AI Edit";
    rs_ui_draw_text_shadow(status, x + 18.0f, y + 10.0f + sz * 4.45f, sz * 0.82f,
                           Fade((Color){142, 242, 198, 255}, alpha), false);
}

void rs_studio_draw(const struct rs_studio *st, const struct rs_session *s,
                    int width, int height)
{
    if (!st || !st->initialized) return;
    if (st->open) draw_studio_panel(st, width, height);
    if (st->learn_active) rs_studio_draw_learn(st, s, width, height);
    if (st->ai_toast_timer > 0.0f) rs_studio_draw_ai_toast(st, width, height);
}
