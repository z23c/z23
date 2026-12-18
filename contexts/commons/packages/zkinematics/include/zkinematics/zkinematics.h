/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZKINEMATICS_H
#define ZKINEMATICS_H

enum { ZK_JOINTS = 32, ZK_DOF = 96, ZK_TASKS = 12, ZK_COM = -1 };

typedef struct { double x, y, z; } zk_vec;
typedef struct { zk_vec column[3]; } zk_rotation;
typedef struct { double q, min, max, rest; } zk_angle;
typedef struct {
    int parent, dof;
    zk_vec offset, axis, centroid;
    double mass;
    zk_angle angle[3];
} zk_joint;
typedef struct { int count; zk_joint joint[ZK_JOINTS]; } zk_body;
typedef struct { zk_vec origin; zk_rotation rotation; } zk_frame;
typedef struct {
    int dof;
    zk_frame frame[ZK_JOINTS];
    zk_vec com;
} zk_pose;
typedef struct {
    int dof;
    zk_vec point, linear[ZK_DOF], angular[ZK_DOF];
} zk_jacobian;
typedef struct {
    int joint;
    zk_vec local, target, weight;
} zk_task;
typedef struct {
    int count;
    double damping, posture, max_step;
    zk_task task[ZK_TASKS];
} zk_goals;

/* Disjoint arguments. False leaves caller data unchanged. */
bool zk_forward(const zk_body *body, zk_pose *out);
bool zk_measure(const zk_body *body, int joint, zk_vec local, zk_jacobian *out);
bool zk_step(zk_body *body, const zk_goals *goals);

#endif
