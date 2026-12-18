/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0
 *
 * zautorig - mesh normalizer and 24-joint humanoid skin-weight solver.
 *
 * Output frame: metres, Y up, feet on y = 0, bounding box centred on X/Z,
 * character facing +Z, so the character's LEFT is +X. Use yaw_deg to turn a
 * source mesh into that facing before rigging.
 *
 * All storage is caller-owned; nothing allocates. Every call returns ZAR_OK
 * or a negative zar_status. On failure every non-NULL output is zeroed (with
 * a bad count only the fixed-size info and skel, as array sizes are unknown);
 * only overlapping buffers leave the outputs untouched.
 */
#ifndef ZAUTORIG_H
#define ZAUTORIG_H

#include <stddef.h>
#include <stdint.h>

#define ZAR_MAX_VERTS ((size_t)1 << 24)
#define ZAR_COORD_MAX 1.0e9f        /* largest accepted |coordinate| */
#define ZAR_HEIGHT_MAX_M 1000.0f    /* largest accepted target height */

enum zar_status {
    ZAR_OK = 0,
    ZAR_E_ARG = -1,        /* NULL, bad count, bad option, overlap */
    ZAR_E_NONFINITE = -2,  /* NaN, Inf or out-of-range coordinate */
    ZAR_E_DEGENERATE = -3  /* mesh height or scale is unusable */
};

/* The right side mirrors the left at a fixed offset of ZAR_SIDE_JOINTS. */
enum zar_joint {
    ZAR_PELVIS, ZAR_SPINE_LO, ZAR_SPINE_HI, ZAR_NECK, ZAR_HEAD, ZAR_JAW,
    ZAR_L_CLAVICLE, ZAR_L_SHOULDER, ZAR_L_ELBOW, ZAR_L_WRIST, ZAR_L_HAND,
    ZAR_L_HIP, ZAR_L_KNEE, ZAR_L_ANKLE, ZAR_L_TOE,
    ZAR_R_CLAVICLE, ZAR_R_SHOULDER, ZAR_R_ELBOW, ZAR_R_WRIST, ZAR_R_HAND,
    ZAR_R_HIP, ZAR_R_KNEE, ZAR_R_ANKLE, ZAR_R_TOE,
    ZAR_JOINT_COUNT
};
#define ZAR_SIDE_JOINTS (ZAR_R_CLAVICLE - ZAR_L_CLAVICLE)

typedef struct zar_norm_opts {
    float target_height_m; /* finite, > 0, <= ZAR_HEIGHT_MAX_M */
    float yaw_deg;         /* about +Y, applied after the axis change */
    int z_up_to_y_up;      /* nonzero: (x, y, z) -> (x, z, -y) */
} zar_norm_opts;

typedef struct zar_norm_info {
    float scale;           /* uniform source-to-metre factor */
    float min[3], max[3];  /* bounds of the normalized mesh */
} zar_norm_info;

typedef struct zar_skin {
    uint8_t bone_idx[4];   /* enum zar_joint; unused slots are 0 */
    float bone_w[4];       /* descending, sums to 1; unused slots are 0 */
} zar_skin;

typedef struct zar_skeleton {
    float joint[ZAR_JOINT_COUNT][3]; /* rest positions */
} zar_skeleton;

/* pos, out_pos and, when given, nrm, out_nrm hold 3*n floats. nrm and
 * out_nrm are both NULL or both set; info is optional. Zero normals stay
 * zero; others come out unit length. */
int zar_normalize_mesh(const float *pos, const float *nrm, size_t n,
                       const zar_norm_opts *opts, float *out_pos,
                       float *out_nrm, zar_norm_info *info);

/* Fit the skeleton to a Y-up, +Z-facing standing humanoid (T or A pose) and
 * write one zar_skin per vertex. A vertex is never weighted to a limb of the
 * opposite side. */
int zar_autorig_24(const float *pos, size_t n, zar_skeleton *skel,
                   zar_skin *skin);

#endif
