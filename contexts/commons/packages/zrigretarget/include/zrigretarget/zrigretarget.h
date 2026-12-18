/* SPDX-License-Identifier: Apache-2.0 */
#ifndef ZRIGRETARGET_H
#define ZRIGRETARGET_H
#include <stddef.h>
#include <stdint.h>

enum { ZRR_MAX_JOINTS = 256 };
typedef struct {
    double x, y, z;
} zrr_vec;
typedef struct {
    double x, y, z, w;
} zrr_quat;
typedef struct {
    zrr_quat src_bind_world, src_pose_world, dst_bind_world;
    size_t parent;
    zrr_vec dst_local_axis;
    double dst_bone_length;
} zrr_joint;
typedef struct {
    zrr_vec position;
    zrr_quat rotation;
} zrr_pose;
typedef struct {
    zrr_vec hip, target, pole;
    double upper, lower, min_bend_rad, max_bend_rad;
} zrr_chain;
typedef struct {
    zrr_vec knee, ankle;
    double bend_rad;
} zrr_solution;

/* Output must be disjoint from input arrays and structs. Failure leaves it unchanged.
   Root is joint zero. Other parents precede their children. */
bool zrr_retarget(const zrr_joint *joints, size_t count, zrr_vec root_delta, double src_hip_height,
                  double dst_hip_height, zrr_pose *out);
/* Pole is a world direction. Zero bend is straight. */
bool zrr_ik(const zrr_chain *chain, zrr_solution *out);
bool zrr_foot_lock(zrr_vec animated, zrr_vec contact, double foot_lock_weight, zrr_vec *out);
/* Supply the original clip sample at end as endpoint, including during playback after end. */
bool zrr_warp(zrr_vec sample, zrr_vec endpoint, zrr_vec target, double time, double start,
              double end, zrr_vec *out);
/* Non-cryptographic regression checksum. Zero indicates invalid input. */
uint64_t zrr_digest(const zrr_pose *poses, size_t count);
#endif
