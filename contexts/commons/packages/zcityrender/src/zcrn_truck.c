/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zcrn_internal.h"
#include <math.h>
#include <string.h>

struct zcrn_node_spec {
    int32_t parent;
    const char *name;
    float pos[3];
    float half_ext[3];
    enum zcrn_material_id mat_id;
};

/* Exact 24 GLB contract nodes for the Project Snowplow municipal truck. */
static const struct zcrn_node_spec k_truck_specs[ZCRN_TRUCK_NODE_COUNT] = {
    {-1, "Chassis",        { 0.00f,  0.85f,  0.00f}, {1.05f, 0.28f, 3.65f}, ZCRN_MAT_STEEL_DARK},
    { 0, "Cab",            { 0.00f,  1.05f, -1.55f}, {1.15f, 0.92f, 1.05f}, ZCRN_MAT_PLOW_YELLOW},
    { 0, "Wheel_FL",       {-1.15f, -0.37f, -2.55f}, {0.24f, 0.48f, 0.48f}, ZCRN_MAT_RUBBER_TIRE},
    { 0, "Wheel_FR",       { 1.15f, -0.37f, -2.55f}, {0.24f, 0.48f, 0.48f}, ZCRN_MAT_RUBBER_TIRE},
    { 0, "Wheel_ML",       {-1.18f, -0.35f,  1.25f}, {0.28f, 0.50f, 0.50f}, ZCRN_MAT_RUBBER_TIRE},
    { 0, "Wheel_MR",       { 1.18f, -0.35f,  1.25f}, {0.28f, 0.50f, 0.50f}, ZCRN_MAT_RUBBER_TIRE},
    { 0, "Wheel_RL",       {-1.18f, -0.35f,  2.65f}, {0.28f, 0.50f, 0.50f}, ZCRN_MAT_RUBBER_TIRE},
    { 0, "Wheel_RR",       { 1.18f, -0.35f,  2.65f}, {0.28f, 0.50f, 0.50f}, ZCRN_MAT_RUBBER_TIRE},
    { 0, "Blade_Pivot",    { 0.00f, -0.12f, -3.72f}, {0.55f, 0.32f, 0.24f}, ZCRN_MAT_STEEL_DARK},
    { 8, "Blade_Lift",     { 0.00f, -0.18f, -0.45f}, {0.72f, 0.14f, 0.45f}, ZCRN_MAT_STEEL_DARK},
    { 9, "Blade_Angle",    { 0.00f,  0.18f, -0.46f}, {1.72f, 0.58f, 0.20f}, ZCRN_MAT_PLOW_YELLOW},
    { 8, "Hydraulic_L",    {-0.42f,  0.34f, -0.22f}, {0.09f, 0.42f, 0.09f}, ZCRN_MAT_STEEL_DARK},
    { 8, "Hydraulic_R",    { 0.42f,  0.34f, -0.22f}, {0.09f, 0.42f, 0.09f}, ZCRN_MAT_STEEL_DARK},
    { 0, "Salt_Hopper",    { 0.00f,  1.08f,  1.25f}, {1.18f, 0.82f, 1.95f}, ZCRN_MAT_PLOW_YELLOW},
    {13, "Salt_Spreader",  { 0.00f, -0.58f,  2.18f}, {0.62f, 0.32f, 0.32f}, ZCRN_MAT_STEEL_DARK},
    { 1, "Steering_Wheel", {-0.46f, -0.12f, -0.55f}, {0.22f, 0.22f, 0.06f}, ZCRN_MAT_RUBBER_TIRE},
    { 1, "Wiper_L",        {-0.42f,  0.02f, -1.07f}, {0.32f, 0.03f, 0.03f}, ZCRN_MAT_STEEL_DARK},
    { 1, "Wiper_R",        { 0.38f,  0.02f, -1.07f}, {0.32f, 0.03f, 0.03f}, ZCRN_MAT_STEEL_DARK},
    { 1, "Beacon_L",       {-0.64f,  1.12f,  0.08f}, {0.14f, 0.14f, 0.14f}, ZCRN_MAT_BEACON_AMBER},
    { 1, "Beacon_R",       { 0.64f,  1.12f,  0.08f}, {0.14f, 0.14f, 0.14f}, ZCRN_MAT_BEACON_AMBER},
    { 0, "Headlight_L",    {-0.88f,  0.42f, -3.55f}, {0.18f, 0.12f, 0.06f}, ZCRN_MAT_HEADLIGHT_LENS},
    { 0, "Headlight_R",    { 0.88f,  0.42f, -3.55f}, {0.18f, 0.12f, 0.06f}, ZCRN_MAT_HEADLIGHT_LENS},
    { 1, "Driver_Seat",    {-0.46f, -0.28f,  0.12f}, {0.32f, 0.48f, 0.34f}, ZCRN_MAT_RUBBER_TIRE},
    { 1, "Camera_Cabin",   {-0.46f,  0.34f,  0.06f}, {0.06f, 0.06f, 0.06f}, ZCRN_MAT_STOREFRONT_GLASS}
};

const char *zcrn_truck_node_name(uint32_t node_id)
{
    if (node_id >= ZCRN_TRUCK_NODE_COUNT) return NULL;
    return k_truck_specs[node_id].name;
}

void zcrn_default_truck_controls(struct zcrn_truck_controls *ctrl)
{
    if (!ctrl) return;
    memset(ctrl, 0, sizeof(*ctrl));
    ctrl->plow_yaw_rad = 0.35f;
    ctrl->headlights_on = true;
    ctrl->beacons_on = true;
}

static void zcrn_mat4_mul(const float a[16], const float b[16], float out[16])
{
    for (int c = 0; c < 4; ++c) {
        for (int r = 0; r < 4; ++r) {
            float s = 0.0f;
            for (int k = 0; k < 4; ++k) s += a[k * 4 + r] * b[c * 4 + k];
            out[c * 4 + r] = s;
        }
    }
}

static void zcrn_trs_mat4(const float pos[3], const float rot[3], float out[16])
{
    /* Column-major T * Ry(rot[1]) * Rx(rot[0]) * Rz(rot[2]). */
    float cx = cosf(rot[0]), sx = sinf(rot[0]);
    float cy = cosf(rot[1]), sy = sinf(rot[1]);
    float cz = cosf(rot[2]), sz = sinf(rot[2]);

    out[0] = cy * cz + sy * sx * sz;
    out[1] = cx * sz;
    out[2] = -sy * cz + cy * sx * sz;
    out[3] = 0.0f;

    out[4] = -cy * sz + sy * sx * cz;
    out[5] = cx * cz;
    out[6] = sy * sz + cy * sx * cz;
    out[7] = 0.0f;

    out[8] = sy * cx;
    out[9] = -sx;
    out[10] = cy * cx;
    out[11] = 0.0f;

    out[12] = pos[0];
    out[13] = pos[1];
    out[14] = pos[2];
    out[15] = 1.0f;
}

static void zcrn_articulate_chassis_wheels(uint32_t id,
                                           const struct zcrn_truck_controls *ctrl,
                                           float pos[3],
                                           float rot[3])
{
    if (id == ZCRN_NODE_CHASSIS) {
        pos[0] += ctrl->root_pos[0];
        pos[1] += ctrl->root_pos[1];
        pos[2] += ctrl->root_pos[2];
        rot[0] = ctrl->root_pitch_rad;
        rot[1] = ctrl->root_yaw_rad;
        rot[2] = ctrl->root_roll_rad;
    } else if (id == ZCRN_NODE_WHEEL_FL || id == ZCRN_NODE_WHEEL_FR) {
        rot[0] = ctrl->wheel_spin_rad;
        rot[1] = zcrn_clampf(ctrl->steer_rad, -0.60f, 0.60f);
    } else if (id >= ZCRN_NODE_WHEEL_ML && id <= ZCRN_NODE_WHEEL_RR) {
        rot[0] = ctrl->wheel_spin_rad;
    }
}

static void zcrn_articulate_equipment(uint32_t id,
                                      const struct zcrn_truck_controls *ctrl,
                                      float pos[3],
                                      float rot[3])
{
    if (id == ZCRN_NODE_BLADE_LIFT) {
        pos[1] += zcrn_clampf(ctrl->plow_lift_m, -0.15f, 0.75f);
    } else if (id == ZCRN_NODE_BLADE_ANGLE) {
        rot[0] = zcrn_clampf(ctrl->plow_tilt_rad, -0.35f, 0.35f);
        rot[1] = zcrn_clampf(ctrl->plow_yaw_rad, -0.65f, 0.65f);
    } else if (id == ZCRN_NODE_HYDRAULIC_L || id == ZCRN_NODE_HYDRAULIC_R) {
        rot[0] = zcrn_clampf(ctrl->plow_lift_m, -0.15f, 0.75f) * 0.45f;
    } else if (id == ZCRN_NODE_SALT_SPREADER) {
        rot[1] = ctrl->salt_spinner_rad;
    } else if (id == ZCRN_NODE_STEERING_WHEEL) {
        rot[2] = zcrn_clampf(ctrl->steer_rad, -0.60f, 0.60f) * 3.5f;
    } else if (id == ZCRN_NODE_WIPER_L || id == ZCRN_NODE_WIPER_R) {
        rot[2] = ctrl->wiper_rad;
    } else if (id == ZCRN_NODE_BEACON_L) {
        rot[1] = ctrl->beacon_l_rad;
    } else if (id == ZCRN_NODE_BEACON_R) {
        rot[1] = ctrl->beacon_r_rad;
    }
}

static void zcrn_compute_node_aabb(const float m[16],
                                   const float h[3],
                                   struct zcrn_aabb *out)
{
    zcrn_aabb_empty(out);
    for (int i = 0; i < 8; ++i) {
        float lx = (i & 1) ? h[0] : -h[0];
        float ly = (i & 2) ? h[1] : -h[1];
        float lz = (i & 4) ? h[2] : -h[2];
        float wp[3] = {
            m[0] * lx + m[4] * ly + m[8] * lz + m[12],
            m[1] * lx + m[5] * ly + m[9] * lz + m[13],
            m[2] * lx + m[6] * ly + m[10] * lz + m[14]
        };
        zcrn_aabb_expand(out, wp);
    }
}

static bool zcrn_truck_controls_finite(const struct zcrn_truck_controls *c)
{
    const float vals[15] = {
        c->root_pos[0], c->root_pos[1], c->root_pos[2],
        c->root_yaw_rad, c->root_pitch_rad, c->root_roll_rad,
        c->steer_rad, c->wheel_spin_rad,
        c->plow_lift_m, c->plow_yaw_rad, c->plow_tilt_rad,
        c->beacon_l_rad, c->beacon_r_rad,
        c->salt_spinner_rad, c->wiper_rad
    };
    for (size_t i = 0; i < 15; ++i) {
        if (!isfinite(vals[i])) return false;
    }
    return true;
}

enum zcontract_err zcrn_truck_eval(const struct zcrn_truck_controls *ctrl,
                                   struct zcrn_truck_rig *out_rig)
{
    if (!ctrl || !out_rig || !zcrn_truck_controls_finite(ctrl)) {
        return ZCONTRACT_INVALID_ARG;
    }
    memset(out_rig, 0, sizeof(*out_rig));
    zcrn_aabb_empty(&out_rig->total_bounds);

    for (uint32_t i = 0; i < ZCRN_TRUCK_NODE_COUNT; ++i) {
        struct zcrn_truck_node *n = &out_rig->nodes[i];
        n->id = i;
        n->parent = k_truck_specs[i].parent;
        n->name = k_truck_specs[i].name;
        memcpy(n->local_pos, k_truck_specs[i].pos, sizeof(n->local_pos));
        memset(n->local_rot_xyz, 0, sizeof(n->local_rot_xyz));
        memcpy(n->box_half_extents, k_truck_specs[i].half_ext, sizeof(n->box_half_extents));
        zcrn_articulate_chassis_wheels(i, ctrl, n->local_pos, n->local_rot_xyz);
        zcrn_articulate_equipment(i, ctrl, n->local_pos, n->local_rot_xyz);

        float local_m[16];
        zcrn_trs_mat4(n->local_pos, n->local_rot_xyz, local_m);
        if (n->parent < 0) {
            memcpy(n->world_mat, local_m, sizeof(local_m));
        } else {
            zcrn_mat4_mul(out_rig->nodes[n->parent].world_mat, local_m, n->world_mat);
        }
        zcrn_compute_node_aabb(n->world_mat, n->box_half_extents, &n->world_bounds);
        zcrn_aabb_merge(&out_rig->total_bounds, &n->world_bounds);
    }
    return ZCONTRACT_OK;
}

static struct zcrn_mat_style zcrn_truck_style(enum zcrn_material_id id,
                                              const struct zcrn_truck_controls *ctrl)
{
    if (id == ZCRN_MAT_PLOW_YELLOW) {
        return (struct zcrn_mat_style){{0.96f, 0.68f, 0.08f, 1.0f}, 0.34f, 0.35f, 0.0f, id};
    }
    if (id == ZCRN_MAT_HEADLIGHT_LENS) {
        float em = ctrl->headlights_on ? 8.0f : 0.0f;
        return (struct zcrn_mat_style){{1.0f, 0.95f, 0.85f, 1.0f}, 0.12f, 0.05f, em, id};
    }
    if (id == ZCRN_MAT_BEACON_AMBER) {
        float em = ctrl->beacons_on ? 6.5f : 0.0f;
        return (struct zcrn_mat_style){{1.0f, 0.56f, 0.04f, 1.0f}, 0.18f, 0.05f, em, id};
    }
    if (id == ZCRN_MAT_RUBBER_TIRE) {
        return (struct zcrn_mat_style){{0.10f, 0.10f, 0.11f, 1.0f}, 0.88f, 0.02f, 0.0f, id};
    }
    if (id == ZCRN_MAT_STOREFRONT_GLASS) {
        return (struct zcrn_mat_style){{0.20f, 0.28f, 0.36f, 0.85f}, 0.08f, 0.15f, 0.05f, id};
    }
    return (struct zcrn_mat_style){{0.22f, 0.24f, 0.27f, 1.0f}, 0.45f, 0.82f, 0.0f, id};
}

enum zcontract_err zcrn_bake_truck(const struct zcrn_truck_rig *rig,
                                   const struct zcrn_truck_controls *ctrl,
                                   struct zcrn_mesh_buf *out_mesh)
{
    if (!rig || !ctrl || !out_mesh || !out_mesh->vertices || !out_mesh->indices) {
        return ZCONTRACT_INVALID_ARG;
    }
    /* Bake all 23 physical nodes (0..22); Camera_Cabin (23) is a camera mount anchor. */
    for (uint32_t i = 0; i < ZCRN_TRUCK_NODE_COUNT; ++i) {
        if (i == ZCRN_NODE_CAMERA_CABIN) continue;
        struct zcrn_mat_style st = zcrn_truck_style(k_truck_specs[i].mat_id, ctrl);
        enum zcontract_err err = zcrn_emit_xform_box(
            out_mesh, rig->nodes[i].world_mat, rig->nodes[i].box_half_extents, &st);
        if (err != ZCONTRACT_OK) return err;
    }
    return ZCONTRACT_OK;
}
