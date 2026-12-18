/* SPDX-License-Identifier: Apache-2.0 */
#ifndef ZCAMERA_H
#define ZCAMERA_H

#include <stdint.h>
#include <stddef.h>

struct zcam_vec3 { float x, y, z; };
/* Column-major, right-handed, clip depth from -w to +w. */
struct zcam_mat4 { float m[16]; };
/* Inward unit normal. Inside when dot(n, p) + d >= 0. */
struct zcam_plane { float nx, ny, nz, d; };
/* Left, right, bottom, top, near, far. */
struct zcam_frustum { struct zcam_plane planes[6]; };
struct zcam_rig {
    struct zcam_vec3 pos, target, up, vel;
    float fov_y_rad, aspect, near_z, far_z, damping_hz, trauma;
    uint64_t shake_seed;
};

bool zcam_perspective(float fov_y_rad, float aspect, float near_z, float far_z,
                      struct zcam_mat4 *out);
bool zcam_ortho(float left, float right, float bottom, float top,
                float near_z, float far_z, struct zcam_mat4 *out);
bool zcam_look_at(struct zcam_vec3 eye, struct zcam_vec3 target, struct zcam_vec3 up,
                  struct zcam_mat4 *out);
bool zcam_frustum_from_vp(const struct zcam_mat4 *vp, struct zcam_frustum *out);
bool zcam_frustum_test_sphere(const struct zcam_frustum *f, struct zcam_vec3 center,
                              float radius, bool *out_visible);
bool zcam_frustum_test_aabb(const struct zcam_frustum *f, struct zcam_vec3 bmin,
                            struct zcam_vec3 bmax, bool *out_visible);
/* Separate storage for the rig and shaken position. */
bool zcam_rig_step(struct zcam_rig *rig, struct zcam_vec3 desired_pos,
                   struct zcam_vec3 desired_target, float dt_s,
                   struct zcam_vec3 *out_shaken_pos);

struct zcam_spring { double position, velocity; };
struct zcam_aabb { struct zcam_vec3 min, max; };

/* Angular frequency in radians/s. Boom state holds extension in metres. */
bool zcam_spring_step(struct zcam_spring *state, double goal, double omega, double dt);
bool zcam_boom_step(struct zcam_spring *arm, struct zcam_vec3 pivot,
                    struct zcam_vec3 desired_eye, const struct zcam_aabb *boxes,
                    size_t count, double probe_radius, double omega, double dt,
                    struct zcam_vec3 *eye);

enum zcam_shot {
    ZCAM_OVER_SHOULDER, ZCAM_ARCADE_MACRO, ZCAM_BOWLING_APPROACH,
    ZCAM_BOWLING_CHASE, ZCAM_BOWLING_PIN_DECK, ZCAM_AVIATION_CHASE,
    ZCAM_AVIATION_COCKPIT, ZCAM_AVIATION_FLYBY, ZCAM_BILLIARDS_OVERHEAD,
    ZCAM_SHOT_COUNT
};
enum { ZCAM_SUBJECT = 1 };
struct zcam_pose {
    struct zcam_vec3 eye;
    double rotation[4]; /* Camera to world, x y z w. */
    double fov_y_rad;
    uint32_t hidden;
};
struct zcam_shake {
    uint64_t seed;
    double trauma, phase;
};
struct zcam_motion {
    double offset[3], angles[3]; /* Local translation, pitch/yaw/roll in radians. */
};

bool zcam_orbit(struct zcam_vec3 pivot, double radius, double yaw, double pitch,
                double fov, struct zcam_pose *out);
bool zcam_preset(enum zcam_shot shot, struct zcam_vec3 subject, double heading,
                 struct zcam_pose *out);
/* Sample a rail segment at normalized time in [0,1]. */
bool zcam_blend(const struct zcam_pose *a, const struct zcam_pose *b,
                double time, struct zcam_pose *out);
bool zcam_view(const struct zcam_pose *pose, const struct zcam_motion *motion,
               struct zcam_mat4 *out);
/* Right handed, depth [0,1], infinite far. */
bool zcam_reverse_z(double fov, double aspect, float near_z, struct zcam_mat4 *out);
bool zcam_add_trauma(struct zcam_shake *state, double amount);
bool zcam_shake_step(struct zcam_shake *state, double dt, double decay,
                     double frequency, double max_offset, double max_angle,
                     struct zcam_motion *out);
uint64_t zcam_digest(const struct zcam_mat4 *matrix);

#endif
