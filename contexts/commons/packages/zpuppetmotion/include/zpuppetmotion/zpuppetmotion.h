/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: caller-owned humanoid motion controller. */
#ifndef ZPUPPETMOTION_H
#define ZPUPPETMOTION_H

#include <stdbool.h>
#include <stdint.h>

enum zpm_gesture {
    ZPM_GESTURE_NONE = 0,
    ZPM_GESTURE_WAVE,
    ZPM_GESTURE_POINT,
    ZPM_GESTURE_VISOR_TAP,
    ZPM_GESTURE_CHEER,
    ZPM_GESTURE_SIT,
    ZPM_GESTURE_COUNT
};
enum zpm_emotion {
    ZPM_EMOTION_NEUTRAL = 0,
    ZPM_EMOTION_HAPPY,
    ZPM_EMOTION_FOCUSED,
    ZPM_EMOTION_SURPRISED,
    ZPM_EMOTION_COUNT
};
struct zpm_spring {
    float value, velocity;
};

struct zpm_input {
    float move_x, move_z, body_yaw;
    float ground_y_left, ground_y_right, air_height, crouch_target;
    float look_target[3];
    bool has_look_target;
    float root_pos[3];
    enum zpm_gesture gesture;
    enum zpm_emotion emotion;
    float emotion_weight;
};

/* Metres and radians. Paired channels are left then right, digits thumb first. */
struct zpm_pose {
    float pelvis_bob_m, pelvis_sway_m, pelvis_yaw, pelvis_roll, pelvis_pitch;
    float spine_pitch, spine_yaw, spine_roll, chest_pitch, chest_yaw, chest_breath;
    float neck_yaw, neck_pitch, head_yaw, head_pitch, head_roll;
    float clavicle_lift[2], shoulder_pitch[2], shoulder_roll[2], shoulder_yaw[2];
    float elbow_flex[2], wrist_pitch[2], wrist_roll[2];
    float hip_pitch[2], hip_roll[2], knee_flex[2], ankle_pitch[2], toe_flex[2], foot_contact[2];
    float finger_curl[2][5], finger_spread[2];
    float blink, brow_up, smile, frown, pucker, press;
};

struct zpm_state {
    struct zpm_spring speed, velocity_x, velocity_z, lean_pitch, turn_bank, crouch, landing,
        pelvis_sway;
    struct zpm_spring head_yaw, head_pitch, neck_yaw, neck_pitch;
    float gesture_w[ZPM_GESTURE_COUNT];
    float gait_phase, prev_yaw, prev_air_height, blink_timer, breath_phase;
    struct zpm_pose last_pose;
};

bool zpm_init(struct zpm_state *state);
bool zpm_spring_step(struct zpm_spring *s, float target, float omega, float dt);
/* Positive vertical distance down, positive forward displacement. */
bool zpm_leg_ik_2bone(float hip_to_foot_y, float hip_to_foot_z, float thigh_len, float shin_len,
                      float *out_hip_pitch, float *out_knee_flex);
/* Use distinct objects. On failure out is cleared and state is unchanged. */
bool zpm_step(struct zpm_state *state, const struct zpm_input *in, float dt, struct zpm_pose *out);
uint64_t zpm_pose_digest(const struct zpm_pose *pose);

#endif
