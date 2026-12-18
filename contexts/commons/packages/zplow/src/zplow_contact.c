/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zplow_internal.h"

#include <math.h>

static double cross2(struct zplw_vec2 a, struct zplw_vec2 b, struct zplw_vec2 c)
{
    return (b.x - a.x) * (c.y - a.y) - (b.y - a.y) * (c.x - a.x);
}

static double quad_area(const struct zplw_vec2 q[4])
{
    double a1 = cross2(q[0], q[1], q[2]);
    double a2 = cross2(q[0], q[2], q[3]);
    return 0.5 * fabs(a1 + a2);
}

static void compute_edge_endpoints(const struct zplw_config *cfg,
                                   const struct zplw_pose *pose,
                                   double angle_rad,
                                   struct zplw_vec2 *out_left,
                                   struct zplw_vec2 *out_right)
{
    double x_center = cfg->hitch_x_m + cfg->blade_offset_x_m;
    double half_w = 0.5 * cfg->width_m;
    /* +angle_rad swings left wing forward (+X) and right wing back (-X),
     * casting snow laterally toward the right curb (-Y body). */
    double bx_l = x_center + half_w * sin(angle_rad);
    double by_l = half_w * cos(angle_rad);
    double bx_r = x_center - half_w * sin(angle_rad);
    double by_r = -half_w * cos(angle_rad);

    double ch = cos(pose->heading_rad);
    double sh = sin(pose->heading_rad);
    out_left->x = pose->vehicle_x_m + bx_l * ch - by_l * sh;
    out_left->y = pose->vehicle_y_m + bx_l * sh + by_l * ch;
    out_right->x = pose->vehicle_x_m + bx_r * ch - by_r * sh;
    out_right->y = pose->vehicle_y_m + bx_r * sh + by_r * ch;
}

static void update_footprint(const struct zplw_config *cfg,
                             const struct zplw_pose *pose,
                             struct zplw_state *st)
{
    struct zplw_vec2 cur_l = {0}, cur_r = {0};
    compute_edge_endpoints(cfg, pose, st->angle_rad, &cur_l, &cur_r);

    if (!st->has_prev_edge) {
        st->prev_left = cur_l;
        st->prev_right = cur_r;
        st->has_prev_edge = true;
    }

    struct zplw_footprint fp = {0};
    fp.prev_left = st->prev_left;
    fp.prev_right = st->prev_right;
    fp.curr_left = cur_l;
    fp.curr_right = cur_r;

    /* CCW quad order: prev_right -> curr_right -> curr_left -> prev_left. */
    fp.quad[0] = fp.prev_right;
    fp.quad[1] = fp.curr_right;
    fp.quad[2] = fp.curr_left;
    fp.quad[3] = fp.prev_left;
    if (cross2(fp.quad[0], fp.quad[1], fp.quad[2]) < 0.0) {
        struct zplw_vec2 tmp = fp.quad[1];
        fp.quad[1] = fp.quad[3];
        fp.quad[3] = tmp;
    }

    double min_x = fp.quad[0].x, max_x = fp.quad[0].x;
    double min_y = fp.quad[0].y, max_y = fp.quad[0].y;
    for (int i = 1; i < 4; ++i) {
        if (fp.quad[i].x < min_x) min_x = fp.quad[i].x;
        if (fp.quad[i].x > max_x) max_x = fp.quad[i].x;
        if (fp.quad[i].y < min_y) min_y = fp.quad[i].y;
        if (fp.quad[i].y > max_y) max_y = fp.quad[i].y;
    }
    fp.aabb_min_x = min_x;
    fp.aabb_max_x = max_x;
    fp.aabb_min_y = min_y;
    fp.aabb_max_y = max_y;
    fp.swept_area_m2 = quad_area(fp.quad);
    fp.effective_width_m = cfg->width_m * cos(st->angle_rad);

    double ch = cos(pose->heading_rad);
    double sh = sin(pose->heading_rad);
    fp.forward_dir = (struct zplw_vec2){ .x = ch, .y = sh };

    /* Cast direction points along blade from leading wing toward trailing wing. */
    double sign = (st->angle_rad >= 0.0) ? -1.0 : 1.0;
    double edge_dx = cur_l.x - cur_r.x;
    double edge_dy = cur_l.y - cur_r.y;
    double edge_len = fmax(1.0e-6, hypot(edge_dx, edge_dy));
    if (fabs(st->angle_rad) < 0.02) {
        fp.cast_dir = fp.forward_dir;
    } else {
        fp.cast_dir = (struct zplw_vec2){
            .x = sign * (edge_dx / edge_len),
            .y = sign * (edge_dy / edge_len)
        };
    }

    double trip_lift = cfg->trip_edge_height_m * (1.0 - cos(st->trip_angle_rad));
    fp.cut_height_m = st->lift_m + trip_lift;
    fp.active_cut = (st->mode != ZPLW_MODE_STOWED) && (fp.cut_height_m < 0.25)
                 && (fp.swept_area_m2 > 1.0e-6);

    st->footprint = fp;
    st->prev_left = cur_l;
    st->prev_right = cur_r;
}

void zplw_solve_contact_and_wrench(const struct zplw_config *cfg,
                                   const struct zplw_pose *pose,
                                   const struct zplw_command *cmd,
                                   struct zplw_state *st)
{
    update_footprint(cfg, pose, st);

    double road_avg = (pose->road_height_l_m + pose->road_height_c_m
                     + pose->road_height_r_m) / 3.0;
    double road_roll = atan2(pose->road_height_l_m - pose->road_height_r_m,
                             cfg->width_m);

    double blade_weight = cfg->mass_kg * cfg->gravity_m_s2;
    double target_edge_z = pose->vehicle_z_m + st->lift_m;
    double stations[3] = {
        pose->road_height_l_m, pose->road_height_c_m, pose->road_height_r_m
    };

    double normal = 0.0;
    int contacting = 0;
    if (st->mode == ZPLW_MODE_STOWED) {
        st->roll_rad = 0.0;
        for (int i = 0; i < 3; ++i) {
            double pen = stations[i] - target_edge_z;
            if (pen > 0.0) {
                normal += (cfg->contact_stiffness / 3.0) * pen;
                contacting++;
            }
        }
    } else {
        /* Float & down-pressure modes allow blade roll-follow to match road crown. */
        st->roll_rad = zplw_clamp(road_roll, -0.25, 0.25);
        double clearance = target_edge_z - road_avg;
        if (clearance <= 0.02) {
            double base_load = blade_weight + st->downforce_n - cmd->snow.lift_n;
            double pen_extra = fmax(0.0, -clearance) * cfg->contact_stiffness * 0.15;
            normal = fmax(0.0, base_load + pen_extra);
            contacting = (normal > 1.0) ? 3 : 0;
        }
    }

    st->contact_normal_n = normal;
    st->contact_fraction = (double)contacting / 3.0;

    double speed_sign = zplw_clamp(pose->forward_speed_m_s / 0.20, -1.0, 1.0);
    st->scrape_drag_n = cfg->scrape_mu * normal * fabs(speed_sign);

    /* Combine scraping friction, snow resistance, and trip-edge shock into truck wrench. */
    double drag_total = st->scrape_drag_n + cmd->snow.drag_n
                      + (st->transmitted_shock_n * fabs(speed_sign));
    double fx = -drag_total * (speed_sign >= 0.0 ? 1.0 : -1.0);
    if (fabs(pose->forward_speed_m_s) < 1.0e-4) fx = -cmd->snow.drag_n;

    /* Angled snow drag naturally generates a lateral side-thrust opposing casting. */
    double blade_side = cmd->snow.side_n
                      + 0.35 * cmd->snow.drag_n * sin(st->angle_rad);
    double fz = (st->mode == ZPLW_MODE_STOWED)
              ? (-blade_weight + normal)
              : (-blade_weight + normal + cmd->snow.lift_n);

    double lever_x = cfg->blade_offset_x_m;
    double yaw_nm = lever_x * blade_side + cmd->snow.cop_offset_m * cmd->snow.drag_n;
    double pitch_nm = -fx * (cfg->hitch_z_m * 0.5) - fz * lever_x;
    double roll_nm = blade_side * (cfg->hitch_z_m * 0.4)
                   + cmd->snow.cop_offset_m * normal * 0.15;

    st->wrench = (struct zplw_truck_wrench){
        .fx_n = fx,
        .fy_n = blade_side,
        .fz_n = fz,
        .roll_nm = roll_nm,
        .pitch_nm = pitch_nm,
        .yaw_nm = yaw_nm
    };
}
