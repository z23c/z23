/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#undef NDEBUG
#include "zexpression/zexpression.h"

#include <assert.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

enum { N = 300 };

struct rec {
    double smile[N], inner[N], jaw[N], close[N];
    double yaw[N], pitch[N], breath[N], nod[N], gesture[N];
    double head_yaw[N], head_pitch[N];
};

static const uint64_t FNV = UINT64_C(1099511628211);
static const uint64_t GOLDEN = UINT64_C(0x865417acd639bf96);

static void line(zdg_node *node, uint16_t id, uint16_t speaker, uint16_t mood,
                 uint16_t next)
{
    memset(node, 0, sizeof *node);
    node->id = id;
    node->speaker_id = speaker;
    node->mood = mood;
    node->next_node = next;
}

static void cues(zb_cue *out)
{
    out[0] = (zb_cue){ZFAC_MBP, 1.35, 1.42, 1.50, 1.0};
    out[1] = (zb_cue){ZFAC_AA, 1.50, 1.66, 1.86, 1.0};
    out[2] = (zb_cue){ZFAC_EE, 1.86, 2.02, 2.20, 0.9};
    out[3] = (zb_cue){ZFAC_OO, 2.20, 2.36, 2.55, 1.0};
}

static zfac_vec look_at(int tick)
{
    zfac_vec left = {-0.8, 0.0, 1.0};
    zfac_vec right = {0.8, 0.0, 1.0};
    zfac_vec up = {0.0, 0.6, 1.0};
    if (tick < 100)
        return left;
    if (tick < 200)
        return right;
    return up;
}

static void take(struct rec *r, int i, const zexp_output *out)
{
    int k;
    r->smile[i] = out->pose.w[ZFAC_SMILE_L];
    r->inner[i] = out->pose.w[ZFAC_INNER_RAISE];
    r->jaw[i] = out->pose.w[ZFAC_JAW_OPEN];
    r->close[i] = out->eyes.left.closure;
    r->yaw[i] = out->eyes.left.yaw;
    r->pitch[i] = out->eyes.left.pitch;
    r->breath[i] = out->breath;
    r->nod[i] = out->head_nod;
    r->gesture[i] = out->gesture;
    r->head_yaw[i] = out->head_yaw;
    r->head_pitch[i] = out->head_pitch;
    for (k = 0; k < ZFAC_AU_COUNT; ++k) {
        assert(out->pose.w[k] >= 0.0);
        assert(out->pose.w[k] <= 1.0);
    }
    assert(fabs(out->eyes.left.yaw) <= 35.0);
    assert(fabs(out->eyes.right.yaw) <= 35.0);
    assert(fabs(out->eyes.left.pitch) <= 25.0);
    assert(fabs(out->eyes.right.pitch) <= 25.0);
    assert(out->eyes.left.closure >= 0.0);
    assert(out->eyes.left.closure <= 1.0);
    assert(out->eyes.right.closure >= 0.0);
    assert(out->eyes.right.closure <= 1.0);
    assert(fabs(out->head_yaw) <= 65.0);
    assert(fabs(out->head_pitch) <= 35.0);
    assert(isfinite(out->breath));
    assert(out->breath >= 0.0);
    assert(out->breath <= 1.0);
}

static uint64_t scene(struct rec *r)
{
    zdg_node nodes[3];
    zdg_graph graph;
    zdg_state state;
    zexp_actor actor;
    zb_cue talk[4];
    uint64_t fold = UINT64_C(14695981039346656037);
    int i;
    line(&nodes[0], 1, 1, ZFAC_JOY, 2);
    line(&nodes[1], 2, 2, ZFAC_NEUTRAL, 3);
    line(&nodes[2], 3, 1, ZFAC_SURPRISE, 0);
    graph.nodes = nodes;
    graph.count = 3;
    graph.start_id = 1;
    cues(talk);
    assert(zdg_begin(&state, &graph) == ZDG_OK);
    assert(zexp_init(&actor, 1, 1) == ZEXP_OK);
    for (i = 0; i < N; ++i) {
        zexp_output out;
        enum zfac_emotion emotion = ZFAC_JOY;
        zfac_vec gaze = look_at(i);
        if (i == 160)
            assert(zdg_advance(&graph, &state) == ZDG_OK);
        if (i == 230)
            assert(zdg_advance(&graph, &state) == ZDG_OK);
        if (i >= 180)
            emotion = ZFAC_SURPRISE;
        assert(zexp_step(&actor, 1.0 / 60.0, emotion, gaze, talk, 4, &graph,
                         &state, &out) == ZEXP_OK);
        take(r, i, &out);
        fold = (fold ^ zexp_digest(&out)) * FNV;
    }
    return fold;
}

static void check_emotion(const struct rec *r)
{
    int i;
    assert(r->smile[0] < 0.2);
    assert(r->smile[179] > 0.85);
    assert(r->inner[180] < 0.25);
    assert(r->inner[N - 1] > 0.75);
    assert(r->smile[N - 1] < 0.2);
    for (i = 1; i < 180; ++i) {
        assert(r->smile[i] + 1.0e-4 >= r->smile[i - 1]);
        assert(r->smile[i] - r->smile[i - 1] < 0.25);
    }
    for (i = 181; i < N; ++i) {
        assert(r->inner[i] + 1.0e-4 >= r->inner[i - 1]);
        assert(r->inner[i] - r->inner[i - 1] < 0.25);
        assert(r->smile[i] <= r->smile[i - 1] + 1.0e-4);
    }
}

static void check_gaze(const struct rec *r)
{
    double left = 0.0;
    double right = 0.0;
    double level = 1.0;
    double up = 1.0;
    double prev;
    int i;
    int moved = 0;
    for (i = 20; i < 95; ++i)
        if (r->yaw[i] < left)
            left = r->yaw[i];
    for (i = 115; i < 190; ++i)
        if (r->yaw[i] > right)
            right = r->yaw[i];
    assert(left < -25.0);
    assert(right > 25.0);
    prev = r->yaw[99];
    for (i = 100; i < 112; ++i) {
        assert(fabs(r->yaw[i] - prev) < 20.0);
        if (r->yaw[i] > prev + 1.0)
            moved++;
        prev = r->yaw[i];
    }
    assert(moved >= 3);
    for (i = 120; i < 190; ++i)
        if (r->close[i] < 0.35 && fabs(r->pitch[i]) < 8.0)
            level = r->close[i];
    for (i = 240; i < N; ++i)
        if (r->close[i] < 0.35 && r->pitch[i] > 12.0)
            up = r->close[i];
    assert(level < 0.35);
    assert(up + 0.04 < level);
}

static void check_speech(const struct rec *r)
{
    double jaw = 0.0;
    double smile = 1.0;
    int i;
    assert(r->jaw[70] < 0.15);
    for (i = 85; i < 156; ++i) {
        if (r->jaw[i] > jaw)
            jaw = r->jaw[i];
        if (r->smile[i] < smile)
            smile = r->smile[i];
        assert(r->jaw[i] <= 1.0);
    }
    assert(jaw > 0.45);
    assert(smile > 0.7);
}

static void check_blink_breath(const struct rec *r)
{
    int rise = 0;
    int peak = 0;
    int fall = 0;
    double lo = 1.0;
    double hi = 0.0;
    int i;
    for (i = 1; i < N; ++i) {
        assert(r->close[i] - r->close[i - 1] < 0.65);
        assert(r->close[i - 1] - r->close[i] < 0.65);
        if (r->close[i] > r->close[i - 1] + 0.02)
            rise = 1;
        if (rise && r->close[i] > 0.8)
            peak = 1;
        if (peak && r->close[i] + 0.02 < r->close[i - 1])
            fall = 1;
        if (r->breath[i] < lo)
            lo = r->breath[i];
        if (r->breath[i] > hi)
            hi = r->breath[i];
        assert(fabs(r->breath[i] - r->breath[i - 1]) < 0.05);
    }
    assert(rise);
    assert(peak);
    assert(fall);
    assert(hi - lo > 0.8);
}

static void check_turns(const struct rec *r)
{
    double nod = 0.0;
    double gesture = 0.0;
    double quiet = 0.0;
    double again = 0.0;
    int i;
    for (i = 40; i < 150; ++i) {
        if (r->nod[i] > nod)
            nod = r->nod[i];
        if (r->gesture[i] > gesture)
            gesture = r->gesture[i];
    }
    for (i = 180; i < 220; ++i)
        if (r->gesture[i] > quiet)
            quiet = r->gesture[i];
    for (i = 250; i < N; ++i)
        if (r->gesture[i] > again)
            again = r->gesture[i];
    assert(nod > 0.45);
    assert(gesture > 0.5);
    assert(quiet < 0.3);
    assert(again > 0.5);
}

static void same(const zexp_actor *actor, const zexp_output *out,
                 const zexp_actor *saved, const zexp_output *saved_out)
{
    assert(memcmp(actor, saved, sizeof *actor) == 0);
    assert(memcmp(out, saved_out, sizeof *out) == 0);
}

static void check_reject(void)
{
    zexp_actor actor;
    zexp_actor saved;
    zexp_output out;
    zexp_output kept;
    zb_cue bad[2];
    zb_cue late;
    zfac_vec gaze = {0.2, 0.0, 1.0};
    zfac_vec bad_gaze = {NAN, 0.0, 1.0};
    zfac_vec inf_gaze = {INFINITY, 0.0, 1.0};
    zdg_state lone = {0};
    assert(zexp_init(&actor, 1, 1) == ZEXP_OK);
    assert(zexp_step(&actor, 1.0 / 60.0, ZFAC_JOY, gaze, NULL, 0, NULL, NULL,
                     &out) == ZEXP_OK);
    saved = actor;
    memset(&kept, 0x5a, sizeof kept);
    out = kept;
    assert(zexp_step(NULL, 0.016, ZFAC_JOY, gaze, NULL, 0, NULL, NULL, &out) ==
           ZEXP_ERR_NULL);
    assert(zexp_step(&actor, 0.016, ZFAC_JOY, gaze, NULL, 0, NULL, NULL, NULL) ==
           ZEXP_ERR_NULL);
    same(&actor, &out, &saved, &kept);
    assert(zexp_step(&actor, 0.0, ZFAC_JOY, gaze, NULL, 0, NULL, NULL, &out) ==
           ZEXP_ERR_VALUE);
    assert(zexp_step(&actor, NAN, ZFAC_JOY, gaze, NULL, 0, NULL, NULL, &out) ==
           ZEXP_ERR_VALUE);
    assert(zexp_step(&actor, INFINITY, ZFAC_JOY, gaze, NULL, 0, NULL, NULL,
                     &out) == ZEXP_ERR_VALUE);
    assert(zexp_step(&actor, 0.016, ZFAC_JOY, bad_gaze, NULL, 0, NULL, NULL,
                     &out) == ZEXP_ERR_VALUE);
    assert(zexp_step(&actor, 0.016, ZFAC_JOY, inf_gaze, NULL, 0, NULL, NULL,
                     &out) == ZEXP_ERR_VALUE);
    assert(zexp_step(&actor, 0.016, (enum zfac_emotion)40, gaze, NULL, 0, NULL,
                     NULL, &out) == ZEXP_ERR_RANGE);
    assert(zexp_step(&actor, 0.016, ZFAC_JOY, gaze, NULL, 2, NULL, NULL, &out) ==
           ZEXP_ERR_NULL);
    bad[0] = (zb_cue){ZFAC_AA, 0.20, 0.30, 0.40, 1.0};
    bad[1] = (zb_cue){ZFAC_EE, 0.05, 0.30, 0.50, 1.0};
    assert(zexp_step(&actor, 0.016, ZFAC_JOY, gaze, bad, 2, NULL, NULL, &out) ==
           ZEXP_ERR_ORDER);
    late = (zb_cue){ZFAC_AA, 0.40, 0.20, 0.60, 1.0};
    assert(zexp_step(&actor, 0.016, ZFAC_JOY, gaze, &late, 1, NULL, NULL, &out) ==
           ZEXP_ERR_ORDER);
    assert(zexp_step(&actor, 0.016, ZFAC_JOY, gaze, NULL, 0, NULL, &lone, &out) ==
           ZEXP_ERR_NULL);
    same(&actor, &out, &saved, &kept);
    assert(zexp_digest(NULL) == 0);
}

int main(void)
{
    struct rec a;
    struct rec b;
    uint64_t first = scene(&a);
    uint64_t second = scene(&b);
    check_emotion(&a);
    check_gaze(&a);
    check_speech(&a);
    check_blink_breath(&a);
    check_turns(&a);
    check_reject();
    assert(first == second);
    assert(memcmp(&a, &b, sizeof a) == 0);
    printf("%016" PRIx64 "\n", first);
    assert(first == GOLDEN);
    return 0;
}
