/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZPBRIK_H
#define ZPBRIK_H

enum { ZP_BONES = 64, ZP_GOALS = 16 };
typedef struct {
    double x, y, z;
} zp_vec;
typedef struct {
    double w, x, y, z;
} zp_quat;
typedef struct {
    zp_vec position;
    zp_quat rotation;
} zp_pose;
typedef enum { ZP_FREE, ZP_HINGE, ZP_CONE } zp_kind;
typedef struct {
    int parent;
    zp_vec offset;
    zp_quat local;
    double mass;
    zp_kind kind;
    zp_vec axis;
    double low, high, swing;
} zp_bone;
typedef struct {
    int count;
    zp_bone bone[ZP_BONES];
    zp_pose world[ZP_BONES];
    zp_vec com;
} zp_rig;
typedef struct {
    int tip;
    zp_vec target;
    bool look;
} zp_goal;
typedef struct {
    int count;
    zp_vec point[ZP_BONES];
} zp_support;

bool zp_update(zp_rig *rig);
bool zp_solve(zp_rig *rig, const zp_goal *goals, int count, const zp_support *support, int iterations);
bool zp_fabrik(zp_rig *rig, int base, int tip, zp_vec target, int iterations);
bool zp_foot(zp_pose *out, zp_vec anchor, double heel, double toe, double half_length, double roll);
bool zp_warp(zp_pose *out, const zp_pose keys[4], double t);
#endif
