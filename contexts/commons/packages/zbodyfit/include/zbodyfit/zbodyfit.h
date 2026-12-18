/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZBODYFIT_H
#define ZBODYFIT_H

#include "zavatar/zavatar.h"
#include "zblendshape/zblendshape.h"
#include "zcontract/zcontract.h"

typedef struct {
    double height_m;        /* [1.40, 2.15] */
    double weight_bmi_norm; /* [-1, 1] */
    double muscularity;     /* [0, 1] */
    double shoulder_ratio;  /* [0.8, 1.25] */
    double hip_ratio;       /* [0.8, 1.25] */
    double leg_ratio;       /* [0.42, 0.54], pelvis height / stature */
    double arm_ratio;       /* [0.38, 0.48], shoulder to hand / stature */
    double head_scale;      /* [0.85, 1.15] */
} zbf_params;

typedef enum {
    ZBF_HEIGHT, ZBF_BMI, ZBF_MUSCLE, ZBF_SHOULDER, ZBF_HIP,
    ZBF_LEG, ZBF_ARM, ZBF_HEAD, ZBF_MORPH_COUNT
} zbf_morph;

typedef struct {
    int parent;
    struct zavt_transform local;
    struct zavt_vec3 rest;
    double length_m, length_scale;
} zbf_joint;

typedef struct {
    double radius_m, height_m;
} zbf_capsule;

typedef struct {
    zbf_joint joints[ZAVT_JOINT_COUNT];
    double crown_y, mass_kg;
    zbf_capsule capsule;
    double morph_weights[ZBF_MORPH_COUNT];
} zbf_skeleton;

/* Standing T-pose in metres, +Y up. Local transforms compose rigidly.
 * Length scales are relative to the reference rig at 1.75 m. */
enum zcontract_err zbf_solve_skeleton(const zbf_params *params, zbf_skeleton *out);

typedef enum {
    ZBF_UNDERLAYER, ZBF_SHIRT_PANTS, ZBF_JACKET_COAT, ZBF_ARMOR_VEST
} zbf_layer;

typedef struct {
    zb_vec position, normal, tangent;
} zbf_skin_sample;

typedef struct {
    size_t sample;
    zb_vec bind_offset; /* fitted tangent, normal × tangent, normal */
} zbf_binding;

typedef struct {
    size_t vertex[3]; /* counterclockwise seen from outside */
} zbf_triangle;

typedef struct {
    zbf_layer layer;
    const zbf_binding *binding;
    const zb_vertex *vertices;
    size_t vertex_count;
} zbf_inner_layer;

typedef struct {
    const zbf_skin_sample *skin;
    size_t skin_count;
    const zbf_binding *binding;
    size_t vertex_count;
    const zbf_triangle *triangles;
    size_t triangle_count;
    const zbf_inner_layer *inner; /* NULL when inner_count is zero */
    size_t inner_count;
    zbf_layer layer;
    double clearance_m;
} zbf_garment;

/* Work storage is caller-owned and may be overwritten on failure. */
typedef struct {
    zb_vertex fitted;
    double distance, next, sum;
    size_t neighbors, next_at_sample;
} zbf_fit_vertex;

typedef struct {
    double floor;
    size_t first;
} zbf_fit_sample;

typedef struct {
    zbf_fit_vertex *vertices;
    size_t vertex_capacity;
    zbf_fit_sample *samples;
    size_t skin_capacity;
} zbf_workspace;

/* Each skin frame defines a local clearance plane. All inner vertices bound
 * to that sample contribute parallel constraints. Successful output satisfies
 * every applicable plane at each vertex. The caller assigns correspondences
 * and supplies lower layers in ascending order, with gaps allowed.
 * Inputs, scratch, and output must occupy disjoint storage. */
enum zcontract_err zbf_fit_garment(const zbf_garment *garment,
                                   const zbf_workspace *work,
                                   zb_vertex *out, size_t capacity);

#endif
