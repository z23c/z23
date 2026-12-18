/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zmotion/zmotion.h"

#include <assert.h>
#include <float.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

static uint64_t digest = UINT64_C(14695981039346656037);

static void record(float value)
{
    uint32_t bits;
    static_assert(sizeof bits == sizeof value);
    memcpy(&bits, &value, sizeof bits);
    for (unsigned i = 0; i < 4; ++i) {
        digest ^= bits & 255u;
        digest *= UINT64_C(1099511628211);
        bits >>= 8;
    }
}

static void zeros(const float *v, int n)
{
    for (int i = 0; i < n; ++i) assert(v[i] == 0);
}

static const struct zmot_weights all = {1, 1, 1, 1, 1, 0};

static void matching(void)
{
    struct zmot_feature f[] = {
        {.clip_id = 2, .frame_index = 8, .hip_vel = {1}},
        {.clip_id = 3, .frame_index = 4, .hip_vel = {1}},
        {.clip_id = 1, .frame_index = 6, .hip_vel = {1.01f}},
        {.clip_id = 4, .frame_index = 2, .hip_vel = {3}}
    };
    struct zmot_feature norm[4];
    float mean[27], inv[27];
    struct zmot_db db;
    struct zmot_match m;
    assert(zmot_db_build(&db, f, 4, norm, mean, inv));
    assert(inv[26] == 1 && fabs(mean[12] - 1.5025) < 1e-6);
    assert(zmot_query(&db, f, &all, 1, 5, &m));
    assert(m.clip_id == 3 && m.frame_index == 4 && m.cost == 0);
    record(m.frame_index);
    struct zmot_weights w = all;
    w.continuity_bonus = .001f;
    assert(zmot_query(&db, f, &w, 1, 5, &m));
    assert(m.clip_id == 1 && m.frame_index == 6);
    record(m.frame_index);
    assert(zmot_query(&db, f, &w, 1, 6, &m) && m.clip_id == 3);
    assert(zmot_query(&db, f + 3, &all, 0, 0, &m));
    assert(m.clip_id == 4 && m.cost == 0);
    record(norm[2].hip_vel[0]);
}

static void scales(void)
{
    struct zmot_feature f[2] = {
        {.foot_pos = {-FLT_MAX}, .foot_vel = {-2}, .hip_vel = {-4},
         .traj_pos_xz = {-8}, .traj_dir_xz = {-FLT_TRUE_MIN}},
        {.foot_pos = {FLT_MAX}, .foot_vel = {2}, .hip_vel = {4},
         .traj_pos_xz = {8}, .traj_dir_xz = {FLT_TRUE_MIN}}
    };
    struct zmot_feature norm[2];
    float mean[27], inv[27];
    struct zmot_db db;
    struct zmot_match m;
    assert(zmot_db_build(&db, f, 2, norm, mean, inv));
    zeros(mean, 27);
    assert(inv[6] == .5f && inv[12] == .25f && inv[15] == .125f);
    assert(inv[0] > 0 && inv[21] == FLT_MAX);
    assert(norm[0].foot_pos[0] == -1 && norm[1].traj_dir_xz[0] == 1);
    struct zmot_feature q = {};
    const struct zmot_weights w = {1, 2, 3, 4, 5, 0};
    assert(zmot_query(&db, &q, &w, 0, 0, &m) && m.cost == 15);
    record((float)m.cost);
    q.traj_dir_xz[0] = FLT_MAX;
    assert(zmot_query(&db, &q, &w, 0, 0, &m));
    assert(isfinite(m.cost) && m.cost > 1e160);
}

static void springs(void)
{
    float origin[2] = {}, goal[] = {2, 0}, p[6], d[6];
    assert(zmot_predict_trajectory(origin, origin, goal, 10, p, d));
    assert(0 < p[0] && p[0] < p[2] - p[0]);
    assert(p[2] - p[0] < p[4] - p[2] && p[4] - p[2] < .4f);
    for (int i = 0; i < 6; i += 2) {
        assert(d[i] == 1 && d[i+1] == 0 && p[i+1] == 0);
        record(p[i]);
    }
    assert(zmot_predict_trajectory(origin, goal, goal, 10, p, d));
    assert(p[4] == 1.2f);
    struct zmot_inertia a = {2, -1}, b = a;
    assert(zmot_inertialize_step(&a, .25f, 8));
    assert(zmot_inertialize_step(&a, .25f, 8));
    assert(zmot_inertialize_step(&b, .5f, 8));
    assert(a.offset > 0 && a.offset < 1 && fabs(a.offset - b.offset) < 1e-6);
    record(b.offset);
    assert(!zmot_inertialize_step(&a, -1, 8) && !a.offset && !a.velocity);
}

static void face(void)
{
    struct zmot_face_rig a = {.weights = {.25f}, .gaze_yaw_rad = FLT_MAX};
    struct zmot_face_rig b = {.weights = {2, -1}, .gaze_yaw_rad = -FLT_MAX}, r;
    assert(zmot_face_blend(&a, &b, 0, &r) && r.gaze_yaw_rad == FLT_MAX);
    assert(zmot_face_blend(&a, &b, 1, &r) && r.gaze_yaw_rad == -FLT_MAX);
    assert(r.weights[0] == 1 && r.weights[1] == 0);
    assert(zmot_face_blend(&a, &b, .5f, &r) && r.gaze_yaw_rad == 0);
    assert(zmot_face_lipsync_step(&a, ZMOT_VIS_SIL, 1, .1f, 10));
    zeros(a.weights + 10, 6);
    assert(zmot_face_lipsync_step(&a, ZMOT_VIS_AA, 1, .1f, 10));
    float aa = a.weights[10];
    assert(aa > .6f && aa < .7f);
    assert(zmot_face_lipsync_step(&a, ZMOT_VIS_MBP, .8f, .1f, 10));
    assert(a.weights[10] > 0 && a.weights[10] < aa && a.weights[14] > .5f);
    for (int i = 0; i < 16; ++i) {
        assert(a.weights[i] >= 0 && a.weights[i] <= 1);
        record(a.weights[i]);
    }
    assert(zmot_face_lipsync_step(&a, ZMOT_VIS_SIL, 1, 10, 10));
    zeros(a.weights + 10, 6);
    float head[3] = {}, target[] = {9, -10, 1};
    assert(zmot_face_look_at(&a, head, target, .2f, .1f));
    assert(a.gaze_yaw_rad == .2f && a.gaze_pitch_rad == -.1f && a.weights[0] == .25f);
    record(a.gaze_pitch_rad);
}

static void invalid_db(void)
{
    struct zmot_db db;
    struct zmot_feature f = {.clip_id = 7}, norm;
    struct zmot_match m = {1, 2, 3};
    float mean[27], inv[27];
    assert(!zmot_db_build(&db, &f, 0, &norm, mean, inv));
    assert(!db.frame_count && !db.norm_frames);
    assert(!zmot_db_build(&db, nullptr, 1, &norm, mean, inv));
    assert(zmot_db_build(&db, &f, 1, &norm, mean, inv));
    struct zmot_weights w = all;
    w.traj_pos_w = NAN;
    assert(!zmot_query(&db, &f, &w, 0, 0, &m));
    assert(!m.cost && !m.frame_index && !m.clip_id);
    assert(!zmot_query(&db, &f, &all, 0, 0, nullptr));
    f.foot_pos[5] = NAN;
    assert(!zmot_query(&db, &f, &all, 0, 0, &m));
    assert(!zmot_db_build(&db, &f, 1, &norm, mean, inv));
    zeros(mean, 27);
    zeros(inv, 27);
    assert(!norm.clip_id && !db.frame_count);
}

static void invalid_animation(void)
{
    float v[3] = {FLT_MAX}, p[6] = {1}, d[6] = {1};
    assert(!zmot_predict_trajectory(v, v, v, 1, p, d));
    zeros(p, 6);
    zeros(d, 6);
    assert(!zmot_predict_trajectory(nullptr, v, v, 1, p, d));
    struct zmot_face_rig r = {.weights = {1}};
    assert(!zmot_face_blend(&r, &r, NAN, &r));
    zeros(r.weights, 16);
    r.weights[2] = 1;
    assert(!zmot_face_lipsync_step(&r, (enum zmot_viseme)7, 1, 1, 1));
    zeros(r.weights, 16);
    assert(!zmot_face_lipsync_step(&r, ZMOT_VIS_AA, NAN, 1, 1));
    assert(!zmot_face_look_at(&r, v, v, 1, 1));
    assert(!zmot_face_look_at(nullptr, v, v, 1, 1));
}

int main(void)
{
    matching();
    scales();
    springs();
    face();
    invalid_db();
    invalid_animation();
    assert(digest == UINT64_C(0xd0e0eed4edb5cb16));
    printf("zmotion FNV-1a-64 %016" PRIx64 "\n", digest);
    return 0;
}
