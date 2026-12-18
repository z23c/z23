/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zmotion/zmotion.h"

#include <float.h>
#include <math.h>
#include <string.h>

static bool finite_values(const float *v, int n)
{
    if (!v) return false;
    for (int i = 0; i < n; ++i)
        if (!isfinite(v[i])) return false;
    return true;
}

static bool unpack(const struct zmot_feature *f, float x[27])
{
    memcpy(x, f->foot_pos, sizeof f->foot_pos);
    memcpy(x + 6, f->foot_vel, sizeof f->foot_vel);
    memcpy(x + 12, f->hip_vel, sizeof f->hip_vel);
    memcpy(x + 15, f->traj_pos_xz, sizeof f->traj_pos_xz);
    memcpy(x + 21, f->traj_dir_xz, sizeof f->traj_dir_xz);
    return finite_values(x, 27);
}

static void normalize(const struct zmot_db *db, const struct zmot_feature *f,
                      struct zmot_feature *out)
{
    float x[27];
    unpack(f, x);
    for (int j = 0; j < 27; ++j)
        x[j] = (float)((x[j] - db->mean[j]) * db->inv_std[j]);
    out->clip_id = f->clip_id;
    out->frame_index = f->frame_index;
    memcpy(out->foot_pos, x, sizeof out->foot_pos);
    memcpy(out->foot_vel, x + 6, sizeof out->foot_vel);
    memcpy(out->hip_vel, x + 12, sizeof out->hip_vel);
    memcpy(out->traj_pos_xz, x + 15, sizeof out->traj_pos_xz);
    memcpy(out->traj_dir_xz, x + 21, sizeof out->traj_dir_xz);
}

/* Welford's centered sum avoids subtracting two large raw moments. */
static bool statistics(struct zmot_db *db, const struct zmot_feature *frames)
{
    double m2[27] = {};
    for (uint32_t i = 0; i < db->frame_count; ++i) {
        float x[27];
        if (!unpack(frames + i, x)) return false;
        for (int j = 0; j < 27; ++j) {
            double delta = x[j] - db->mean[j];
            db->mean[j] += delta / (i + 1.0);
            m2[j] += delta * (x[j] - db->mean[j]);
        }
    }
    for (int j = 0; j < 27; ++j)
        db->inv_std[j] = m2[j] == 0 ? 1 : sqrt(db->frame_count / m2[j]);
    return true;
}

bool zmot_db_build(struct zmot_db *db, const struct zmot_feature *frames,
                   uint32_t frame_count, struct zmot_feature *norm_frames,
                   float out_mean[27], float out_inv_std[27])
{
    struct zmot_db tmp = {.norm_frames = norm_frames, .frame_count = frame_count};
    if (!db || !frames || !frame_count || !norm_frames || !out_mean || !out_inv_std ||
        !statistics(&tmp, frames)) {
        if (db) *db = (struct zmot_db){};
        if (norm_frames)
            for (uint32_t i = 0; i < frame_count; ++i)
                norm_frames[i] = (struct zmot_feature){};
        if (out_mean) memset(out_mean, 0, 27 * sizeof(float));
        if (out_inv_std) memset(out_inv_std, 0, 27 * sizeof(float));
        return false;
    }
    for (int j = 0; j < 27; ++j) {
        out_mean[j] = (float)tmp.mean[j];
        out_inv_std[j] = (float)fmin(FLT_MAX, tmp.inv_std[j]);
    }
    for (uint32_t i = 0; i < frame_count; ++i)
        normalize(&tmp, frames + i, norm_frames + i);
    *db = tmp;
    return true;
}

static bool prepare_query(const struct zmot_db *db, const struct zmot_feature *q,
                          double z[27])
{
    float x[27];
    if (!unpack(q, x)) return false;
    for (int j = 0; j < 27; ++j) {
        if (!isfinite(db->mean[j]) || !isfinite(db->inv_std[j]) || db->inv_std[j] <= 0)
            return false;
        double v = (x[j] - db->mean[j]) * db->inv_std[j];
        if (!isfinite(v)) return false;
        /* Match the stored rounding for exact hits, retaining wider outliers. */
        z[j] = fabs(v) <= FLT_MAX ? (float)v : v;
    }
    return true;
}

static bool distance_cost(const struct zmot_feature *f, const double z[27],
                          const struct zmot_weights *w, double *cost)
{
    const int end[] = {6, 12, 15, 21, 27};
    const float weight[] = {w->foot_pos_w, w->foot_vel_w, w->hip_vel_w,
                            w->traj_pos_w, w->traj_dir_w};
    float x[27];
    if (!unpack(f, x)) return false;
    *cost = 0;
    int j = 0;
    for (int k = 0; k < 5; ++k) {
        if (!isfinite(weight[k]) || weight[k] < 0) return false;
        for (; j < end[k]; ++j) {
            double d = z[j] - x[j];
            *cost += weight[k] * d * d;
        }
    }
    return isfinite(*cost);
}

static bool better(double cost, uint32_t index, struct zmot_match best)
{
    return cost < best.cost || (cost == best.cost && index < best.frame_index);
}

bool zmot_query(const struct zmot_db *db, const struct zmot_feature *query,
                const struct zmot_weights *weights, uint32_t cur_clip_id,
                uint32_t cur_frame, struct zmot_match *out)
{
    if (!out) return false;
    *out = (struct zmot_match){};
    double z[27];
    if (!db || !db->norm_frames || !db->frame_count || !query || !weights ||
        !isfinite(weights->continuity_bonus) || weights->continuity_bonus < 0 ||
        !prepare_query(db, query, z)) return false;
    struct zmot_match best = {.cost = INFINITY};
    for (uint32_t i = 0; i < db->frame_count; ++i) {
        const struct zmot_feature *f = db->norm_frames + i;
        double cost;
        if (!distance_cost(f, z, weights, &cost)) return false;
        if (f->clip_id == cur_clip_id && f->frame_index == (uint64_t)cur_frame + 1)
            cost -= weights->continuity_bonus;
        if (better(cost, f->frame_index, best))
            best = (struct zmot_match){f->clip_id, f->frame_index, cost};
    }
    best.cost = fmax(0, best.cost);
    *out = best;
    return true;
}

static bool valid_step(float dt, float rate)
{
    return isfinite(dt) && dt >= 0 && isfinite(rate) && rate > 0;
}

bool zmot_inertialize_step(struct zmot_inertia *state, float dt_s, float rate)
{
    if (!state) return false;
    double x = state->offset, v = state->velocity;
    *state = (struct zmot_inertia){};
    if (!valid_step(dt_s, rate) || !isfinite(x) || !isfinite(v)) return false;
    double u = (double)rate * dt_s;
    double decay = exp(-u);
    double slope = v + rate * x;
    double next = (x + slope * dt_s) * decay;
    double speed = (v - slope * u) * decay;
    if (fabs(next) > FLT_MAX || fabs(speed) > FLT_MAX) return false;
    *state = (struct zmot_inertia){(float)next, (float)speed};
    return true;
}

/* Integrate v(t) = desired + (initial - desired)(1 + rate*t)exp(-rate*t). */
static bool sample_path(const float *p, const float *v, const float *goal,
                        double rate, double t, float *pos, float *dir)
{
    double u = rate * t, decay = exp(-u);
    double integral = (-2 * expm1(-u) - u * decay) / rate;
    double velocity[2];
    for (int j = 0; j < 2; ++j) {
        double delta = (double)v[j] - goal[j];
        double x = p[j] + goal[j] * t + delta * integral;
        if (fabs(x) > FLT_MAX) return false;
        pos[j] = (float)x;
        velocity[j] = goal[j] + delta * (1 + u) * decay;
    }
    double length = hypot(velocity[0], velocity[1]);
    for (int j = 0; j < 2; ++j)
        dir[j] = length == 0 ? 0 : (float)(velocity[j] / length);
    return true;
}

bool zmot_predict_trajectory(const float pos_xz[2], const float vel_xz[2],
                             const float desired_vel_xz[2], float responsiveness,
                             float out_pos_xz[6], float out_dir_xz[6])
{
    bool ok = out_pos_xz && out_dir_xz && finite_values(pos_xz, 2) &&
              finite_values(vel_xz, 2) && finite_values(desired_vel_xz, 2) &&
              valid_step(0, responsiveness);
    for (int i = 0; ok && i < 3; ++i)
        ok = sample_path(pos_xz, vel_xz, desired_vel_xz, responsiveness,
                         (i + 1) / 5.0, out_pos_xz + 2*i, out_dir_xz + 2*i);
    if (!ok) {
        if (out_pos_xz) memset(out_pos_xz, 0, 6 * sizeof(float));
        if (out_dir_xz) memset(out_dir_xz, 0, 6 * sizeof(float));
    }
    return ok;
}

static bool finite_face(const struct zmot_face_rig *rig)
{
    return rig && finite_values(rig->weights, 16) &&
           isfinite(rig->gaze_yaw_rad) && isfinite(rig->gaze_pitch_rad);
}

static bool valid_face(const struct zmot_face_rig *rig)
{
    if (!finite_face(rig)) return false;
    for (int i = 0; i < 16; ++i)
        if (rig->weights[i] < 0 || rig->weights[i] > 1) return false;
    return true;
}

static bool clear_face(struct zmot_face_rig *rig)
{
    if (rig) *rig = (struct zmot_face_rig){};
    return false;
}

static float interpolate(float a, float b, double alpha)
{
    if (alpha == 0) return a;
    if (alpha == 1) return b;
    return (float)((1 - alpha) * a + alpha * b);
}

bool zmot_face_blend(const struct zmot_face_rig *a, const struct zmot_face_rig *b,
                     float alpha, struct zmot_face_rig *out)
{
    if (!out || !finite_face(a) || !finite_face(b) ||
        !isfinite(alpha) || alpha < 0 || alpha > 1) return clear_face(out);
    for (int i = 0; i < 16; ++i) {
        float w = interpolate(a->weights[i], b->weights[i], alpha);
        out->weights[i] = fminf(1, fmaxf(0, w));
    }
    out->gaze_yaw_rad = interpolate(a->gaze_yaw_rad, b->gaze_yaw_rad, alpha);
    out->gaze_pitch_rad = interpolate(a->gaze_pitch_rad, b->gaze_pitch_rad, alpha);
    return true;
}

bool zmot_face_lipsync_step(struct zmot_face_rig *rig, enum zmot_viseme target,
                            float intensity, float dt_s, float smooth_rate)
{
    if (!valid_face(rig) || (unsigned)target > ZMOT_VIS_TH ||
        !isfinite(intensity) || intensity < 0 || intensity > 1 ||
        !valid_step(dt_s, smooth_rate)) return clear_face(rig);
    double alpha = -expm1(-(double)dt_s * smooth_rate);
    for (unsigned i = 10; i < 16; ++i) {
        float goal = i == 9u + target ? intensity : 0;
        rig->weights[i] = interpolate(rig->weights[i], goal, alpha);
    }
    return true;
}

static float limited(double angle, float limit)
{
    return (float)fmax(-limit, fmin(limit, angle));
}

bool zmot_face_look_at(struct zmot_face_rig *rig, const float head_pos[3],
                       const float target_pos[3], float max_yaw_rad, float max_pitch_rad)
{
    if (!valid_face(rig) || !finite_values(head_pos, 3) || !finite_values(target_pos, 3) ||
        !isfinite(max_yaw_rad) || !isfinite(max_pitch_rad) ||
        max_yaw_rad < 0 || max_pitch_rad < 0) return clear_face(rig);
    double x = (double)target_pos[0] - head_pos[0];
    double y = (double)target_pos[1] - head_pos[1];
    double z = (double)target_pos[2] - head_pos[2];
    double horizontal = hypot(x, z);
    if (horizontal == 0 && y == 0) return clear_face(rig);
    rig->gaze_yaw_rad = horizontal == 0 ? 0 : limited(atan2(x, z), max_yaw_rad);
    rig->gaze_pitch_rad = limited(atan2(y, horizontal), max_pitch_rad);
    return true;
}
