/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#ifndef ZMOTION_H
#define ZMOTION_H

#include <stdint.h>

struct zmot_feature {
    uint32_t clip_id, frame_index;
    float foot_pos[6], foot_vel[6], hip_vel[3], traj_pos_xz[6], traj_dir_xz[6];
};

struct zmot_weights {
    float foot_pos_w, foot_vel_w, hip_vel_w, traj_pos_w, traj_dir_w, continuity_bonus;
};

struct zmot_db {
    const struct zmot_feature *norm_frames;
    uint32_t frame_count;
    double mean[27], inv_std[27];
};

struct zmot_match {
    uint32_t clip_id, frame_index;
    double cost;
};

/* Use distinct buffers. Keep norm_frames alive and unchanged while querying.
 * On failure all supplied outputs (including in/out state) are cleared. */
bool zmot_db_build(struct zmot_db *db, const struct zmot_feature *frames,
                   uint32_t frame_count, struct zmot_feature *norm_frames,
                   float out_mean[27], float out_inv_std[27]);
bool zmot_query(const struct zmot_db *db, const struct zmot_feature *query,
                const struct zmot_weights *weights, uint32_t cur_clip_id,
                uint32_t cur_frame, struct zmot_match *out);
bool zmot_predict_trajectory(const float pos_xz[2], const float vel_xz[2],
                             const float desired_vel_xz[2], float responsiveness,
                             float out_pos_xz[6], float out_dir_xz[6]);

/* Initialize with outgoing minus incoming pose and velocity per channel.
 * Add the decaying offset to the incoming pose after each step. */
struct zmot_inertia {
    float offset, velocity;
};
bool zmot_inertialize_step(struct zmot_inertia *state, float dt_s, float rate);

enum zmot_viseme {
    ZMOT_VIS_SIL = 0, ZMOT_VIS_AA = 1, ZMOT_VIS_EE = 2, ZMOT_VIS_OO = 3,
    ZMOT_VIS_FV = 4, ZMOT_VIS_MBP = 5, ZMOT_VIS_TH = 6
};

struct zmot_face_rig {
    float weights[16]; /* 0..9 expression, 10..15 AA through TH */
    float gaze_yaw_rad;
    float gaze_pitch_rad;
};

bool zmot_face_blend(const struct zmot_face_rig *a, const struct zmot_face_rig *b,
                     float alpha, struct zmot_face_rig *out);
bool zmot_face_lipsync_step(struct zmot_face_rig *rig, enum zmot_viseme target,
                            float intensity, float dt_s, float smooth_rate);
bool zmot_face_look_at(struct zmot_face_rig *rig, const float head_pos[3],
                       const float target_pos[3], float max_yaw_rad, float max_pitch_rad);

#endif
