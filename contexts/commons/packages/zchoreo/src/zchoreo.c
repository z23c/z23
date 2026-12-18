/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zchoreo/zchoreo.h"

#include <string.h>

/* Quarter-wave table: SIN_Q[k] = round(1000 * sin(k * 90 / 64 degrees)). */
static const int16_t SIN_Q[65] = {
    0, 25, 49, 74, 98, 122, 147, 171, 195, 219, 243, 267, 290, 314, 337, 360,
    383, 405, 428, 450, 471, 493, 514, 535, 556, 576, 596, 615, 634, 653, 672, 690,
    707, 724, 741, 757, 773, 788, 803, 818, 831, 845, 858, 870, 882, 893, 904, 914,
    924, 933, 942, 950, 957, 964, 970, 976, 981, 985, 989, 992, 995, 997, 999, 1000,
    1000,
};

#define BAR_MS 240000u   /* four beats at one beat per 60000 / bpm ms */
#define POP_PEAK_MS 160u
#define POP_MS 240u
#define POP_OVERSHOOT_MILLI 1120u
#define FADE_MS 300u

typedef struct clip_spec {
    int16_t cycles;          /* wave cycles per bar */
    int16_t bob_mm;
    int16_t twist_mrad;
    int16_t nod_mrad;
    int16_t head_base_mrad;
    int16_t arm_amp_mrad;
    int16_t arm_base_mrad;
    int16_t elbow_base_mrad;
    int16_t leg_amp_mrad;
    int16_t knee_base_mrad;
} clip_spec;

/* Columns: cycles bob twist nod head_base arm_amp arm_base elbow_base leg_amp knee_base */
static const clip_spec SPECS[ZCH_CLIP_COUNT] = {
    [ZCH_CLIP_IDLE_BREATHE] = {1, 4, 40, 30, 0, 60, 200, 300, 0, 50},
    [ZCH_CLIP_DANCE_GROOVE] = {2, 30, 200, 120, 0, 500, 300, 600, 250, 200},
    [ZCH_CLIP_DANCE_WAVE] = {4, 20, 150, 80, 0, 700, 500, 900, 150, 150},
    [ZCH_CLIP_DANCE_SPIN] = {1, 15, 1200, 60, 0, 400, 900, 400, 200, 300},
    [ZCH_CLIP_DANCE_VICTORY] = {1, 25, 100, 100, -200, 300, 2200, 200, 80, 100},
    [ZCH_CLIP_KATA_GUARD] = {1, 0, 0, 0, 0, 0, 1200, 1500, 0, 500},
    [ZCH_CLIP_KATA_KICK] = {1, 40, 500, 0, 0, 300, 600, 800, 1200, 900},
    [ZCH_CLIP_KATA_SLASH] = {2, 35, 900, 50, 0, 1400, 800, 300, 300, 400},
    [ZCH_CLIP_BOW_GREET] = {1, 0, 0, 0, 700, 0, 300, 200, 0, 0},
};

/* ---- pose ---------------------------------------------------------------- */

/* Sine in thousandths for a 256-step period. */
static int32_t sin_milli(uint32_t phase)
{
    uint32_t p = phase & 255u;
    uint32_t r = p & 63u;
    int32_t v = (p & 64u) ? SIN_Q[64u - r] : SIN_Q[r];
    return (p & 128u) ? -v : v;
}

static int32_t iabs32(int32_t v)
{
    return v < 0 ? -v : v;
}

static int clip_ok(zch_clip clip)
{
    return (unsigned)clip < (unsigned)ZCH_CLIP_COUNT;
}

static int bpm_ok(uint32_t bpm)
{
    return bpm >= ZCH_BPM_MIN && bpm <= ZCH_BPM_MAX;
}

/* Position within the clip cycle as 0..255. Periods are at least 300 ms. */
static uint32_t cycle_phase(uint32_t time_ms, uint32_t bpm, int16_t cycles)
{
    /* Reduce only after multiplying so fractional periods never accumulate drift. */
    uint64_t ticks = (uint64_t)time_ms * bpm * (uint32_t)cycles;
    return (uint32_t)((ticks % BAR_MS) * 256u / BAR_MS);
}

static void fill_pose(const clip_spec *s, uint32_t p, zch_pose *o)
{
    int32_t sn = sin_milli(p);
    int32_t cs = sin_milli(p + 64u);
    int32_t sn2 = sin_milli(2u * p);
    int32_t cs2 = sin_milli(2u * p + 64u);
    int32_t swing = s->arm_amp_mrad * sn / 1000;
    int32_t roll = s->arm_amp_mrad * cs / 2000;
    int32_t leg = s->leg_amp_mrad * sn / 1000;

    o->pelvis_bob_mm = s->bob_mm * sn2 / 1000;
    o->torso_twist_mrad = s->twist_mrad * sn / 1000;
    o->head_nod_mrad = s->head_base_mrad + s->nod_mrad * cs2 / 1000;
    o->l_arm_pitch_mrad = s->arm_base_mrad + swing;
    o->r_arm_pitch_mrad = s->arm_base_mrad - swing;
    o->l_arm_roll_mrad = roll;
    o->r_arm_roll_mrad = -roll;
    o->l_elbow_mrad = s->elbow_base_mrad + roll;
    o->r_elbow_mrad = s->elbow_base_mrad - roll;
    o->l_leg_hip_mrad = leg;
    o->r_leg_hip_mrad = -leg;
    o->l_leg_knee_mrad = s->knee_base_mrad + s->leg_amp_mrad * iabs32(cs) / 1000;
    o->r_leg_knee_mrad = s->knee_base_mrad + s->leg_amp_mrad * iabs32(sn) / 1000;
}

zch_status zch_eval_pose(zch_clip clip, uint32_t time_ms, uint32_t bpm, zch_pose *out)
{
    if (out == NULL) return ZCH_ERR_NULL;
    memset(out, 0, sizeof *out);
    if (!clip_ok(clip)) return ZCH_ERR_CLIP;
    if (!bpm_ok(bpm)) return ZCH_ERR_BPM;
    if (time_ms > ZCH_MAX_TIME_MS) return ZCH_ERR_RANGE;
    fill_pose(&SPECS[clip], cycle_phase(time_ms, bpm, SPECS[clip].cycles), out);
    return ZCH_OK;
}

/* ---- speech bubble ------------------------------------------------------- */

static zch_status bubble_check(zch_bubble_style style, const char *text, size_t len,
                               uint32_t cps, uint32_t hold)
{
    if ((unsigned)style >= (unsigned)ZCH_BUBBLE_STYLE_COUNT) return ZCH_ERR_STYLE;
    if (text == NULL || len == 0 || len > ZCH_MAX_TEXT) return ZCH_ERR_TEXT;
    if (cps == 0 || cps > ZCH_MAX_CHARS_PER_SEC || hold > ZCH_MAX_HOLD_MS) return ZCH_ERR_RANGE;
    return ZCH_OK;
}

/* Pop-in: rise to the overshoot peak, then settle back to 1000 milli. */
static uint32_t pop_scale(uint32_t e)
{
    if (e >= POP_MS) return 1000u;
    if (e < POP_PEAK_MS) return POP_OVERSHOOT_MILLI * e / POP_PEAK_MS;
    return POP_OVERSHOOT_MILLI
         - (POP_OVERSHOOT_MILLI - 1000u) * (e - POP_PEAK_MS) / (POP_MS - POP_PEAK_MS);
}

static void bubble_eval(zch_bubble *b)
{
    uint32_t e = b->elapsed_ms;
    uint64_t typed = (uint64_t)e * b->chars_per_sec / 1000u;
    uint64_t typing_done = ((uint64_t)b->text_len * 1000u + b->chars_per_sec - 1u)
                         / b->chars_per_sec;
    uint64_t hold_from = typing_done > POP_MS ? typing_done : POP_MS;
    uint64_t fade_at = hold_from + b->hold_ms;

    b->visible_chars = typed < b->text_len ? (size_t)typed : b->text_len;
    b->scale_milli = pop_scale(e);
    if (e < fade_at) {
        b->phase = ZCH_BUBBLE_ACTIVE;
        b->alpha_milli = 1000u;
    } else if (e < fade_at + FADE_MS) {
        b->phase = ZCH_BUBBLE_FADING;
        b->alpha_milli = (uint32_t)((fade_at + FADE_MS - e) * 1000u / FADE_MS);
    } else {
        b->phase = ZCH_BUBBLE_DONE;
        b->alpha_milli = 0u;
    }
}

zch_status zch_bubble_init(zch_bubble *b)
{
    if (b == NULL) return ZCH_ERR_NULL;
    memset(b, 0, sizeof *b);
    return ZCH_OK;
}

zch_status zch_bubble_show(zch_bubble *b, zch_bubble_style style, const char *text,
                           size_t text_len, uint32_t chars_per_sec, uint32_t hold_ms)
{
    zch_status st;
    if (b == NULL) return ZCH_ERR_NULL;
    memset(b, 0, sizeof *b);
    st = bubble_check(style, text, text_len, chars_per_sec, hold_ms);
    if (st != ZCH_OK) return st;
    b->text = text;
    b->text_len = text_len;
    b->style = style;
    b->chars_per_sec = chars_per_sec;
    b->hold_ms = hold_ms;
    b->phase = ZCH_BUBBLE_ACTIVE;
    bubble_eval(b);
    return ZCH_OK;
}

/* A refused step leaves the bubble exactly as it was. */
zch_status zch_bubble_step(zch_bubble *b, uint32_t dt_ms)
{
    if (b == NULL) return ZCH_ERR_NULL;
    if (b->phase < ZCH_BUBBLE_ACTIVE || b->phase > ZCH_BUBBLE_DONE) return ZCH_ERR_STATE;
    if (bubble_check(b->style, b->text, b->text_len, b->chars_per_sec, b->hold_ms) != ZCH_OK)
        return ZCH_ERR_STATE;
    if (b->elapsed_ms > ZCH_MAX_TIME_MS) return ZCH_ERR_RANGE;
    if (dt_ms > ZCH_MAX_TIME_MS - b->elapsed_ms) return ZCH_ERR_RANGE;
    b->elapsed_ms += dt_ms;
    bubble_eval(b);
    return ZCH_OK;
}

/* ---- movie timeline ------------------------------------------------------ */

static zch_status cue_timing_check(uint32_t end_ms, const zch_cue *c)
{
    if (c->duration_ms == 0 || c->duration_ms > ZCH_MAX_TIME_MS) return ZCH_ERR_RANGE;
    if (c->start_ms > ZCH_MAX_TIME_MS - c->duration_ms) return ZCH_ERR_RANGE;
    if (c->start_ms < end_ms) return ZCH_ERR_ORDER;
    return ZCH_OK;
}

static zch_status cue_content_check(const zch_cue *c)
{
    if (!clip_ok(c->clip)) return ZCH_ERR_CLIP;
    if (!bpm_ok(c->bpm)) return ZCH_ERR_BPM;
    if ((unsigned)c->camera >= (unsigned)ZCH_SHOT_COUNT) return ZCH_ERR_SHOT;
    if (c->emotion_id >= ZCH_EMOTION_COUNT) return ZCH_ERR_EMOTION;
    if (c->text_len == 0) return ZCH_OK;
    return bubble_check(c->style, c->text, c->text_len, c->chars_per_sec, c->hold_ms);
}

/* Both append and sample accept caller-owned, mutable timelines. */
static zch_status movie_check(const zch_movie *m)
{
    uint32_t end_ms = 0;
    if (m->count > ZCH_MAX_CUES) return ZCH_ERR_STATE;
    for (uint32_t i = 0; i < m->count; ++i) {
        const zch_cue *c = &m->cues[i];
        zch_status st = cue_timing_check(end_ms, c);
        if (st == ZCH_OK) st = cue_content_check(c);
        if (st != ZCH_OK) return st;
        end_ms = c->start_ms + c->duration_ms;
    }
    return end_ms == m->end_ms ? ZCH_OK : ZCH_ERR_STATE;
}

zch_status zch_movie_init(zch_movie *m)
{
    if (m == NULL) return ZCH_ERR_NULL;
    memset(m, 0, sizeof *m);
    return ZCH_OK;
}

zch_status zch_movie_add_cue(zch_movie *m, const zch_cue *cue)
{
    zch_status st;
    if (m == NULL || cue == NULL) return ZCH_ERR_NULL;
    st = movie_check(m);
    if (st != ZCH_OK) return st;
    if (m->count == ZCH_MAX_CUES) return ZCH_ERR_FULL;
    st = cue_timing_check(m->end_ms, cue);
    if (st == ZCH_OK) st = cue_content_check(cue);
    if (st != ZCH_OK) return st;
    m->cues[m->count] = *cue;
    m->count += 1u;
    m->end_ms = cue->start_ms + cue->duration_ms;
    return ZCH_OK;
}

static uint32_t find_cue(const zch_movie *m, uint32_t t)
{
    for (uint32_t i = 0; i < m->count; ++i) {
        const zch_cue *c = &m->cues[i];
        if (t >= c->start_ms && t - c->start_ms < c->duration_ms) return i;
    }
    return m->count;
}

static zch_status frame_bubble(const zch_cue *c, uint32_t local, zch_bubble *b)
{
    zch_status st;
    if (c->text_len == 0) return ZCH_OK;
    st = zch_bubble_show(b, c->style, c->text, c->text_len, c->chars_per_sec, c->hold_ms);
    if (st != ZCH_OK) return st;
    return zch_bubble_step(b, local);
}

zch_status zch_movie_sample(const zch_movie *m, uint32_t time_ms, zch_frame *out)
{
    zch_status st;
    uint32_t i;
    const zch_cue *c;
    uint32_t local;

    if (out == NULL) return ZCH_ERR_NULL;
    memset(out, 0, sizeof *out);
    if (m == NULL) return ZCH_ERR_NULL;
    st = movie_check(m);
    if (st != ZCH_OK) return st;
    if (time_ms >= m->end_ms) return ZCH_ERR_RANGE;
    i = find_cue(m, time_ms);
    if (i == m->count) return ZCH_ERR_RANGE;
    c = &m->cues[i];
    local = time_ms - c->start_ms;
    st = zch_eval_pose(c->clip, local, c->bpm, &out->pose);
    if (st == ZCH_OK) st = frame_bubble(c, local, &out->bubble);
    if (st != ZCH_OK) {
        memset(out, 0, sizeof *out);
        return st;
    }
    out->cue_index = i;
    out->clip = c->clip;
    out->camera = c->camera;
    out->emotion_id = c->emotion_id;
    return ZCH_OK;
}
