/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "climb_internal.h"

static struct zclimb_anchor anchor(climb_vec center, climb_vec tangent, double offset,
    climb_vec normal, bool contact)
{
    return (struct zclimb_anchor){climb_add(center, climb_scale(tangent, offset)), normal, contact};
}

static void ladder_contacts(const struct zclimb_state *s, struct zclimb_pose *pose)
{
    unsigned top = s->ladder.rung_count - 1;
    double rung = s->progress * top;
    unsigned base = (unsigned)floor(rung);
    double fraction = rung - base;
    unsigned index = base + (fraction >= .5);
    unsigned left = index + (index % 2);
    unsigned right = index + (1 - index % 2);
    bool moving = fraction > .2 && fraction < .8;
    bool left_locked = !moving || base % 2 == 1;
    bool right_locked = !moving || base % 2 == 0;
    climb_vec normal = climb_sub(s->normal, climb_scale(s->ladder.axis,
        climb_dot(s->normal, s->ladder.axis)));
    normal = climb_scale(normal, 1 / sqrt(climb_dot(normal, normal)));
    double width = fmin(s->ladder.width * .4, s->radius * .8);
    unsigned foot_top = top > 0 ? top - 1 : 0;
    pose->left_hand = anchor(climb_rung(&s->ladder, fmin(right + 2, top)), s->tangent, -width, normal, right_locked);
    pose->right_hand = anchor(climb_rung(&s->ladder, fmin(left + 2, top)), s->tangent, width, normal, left_locked);
    pose->left_foot = anchor(climb_rung(&s->ladder, fmin(left, foot_top)), s->tangent, -width, normal, left_locked);
    pose->right_foot = anchor(climb_rung(&s->ladder, fmin(right, foot_top)), s->tangent, width, normal, right_locked);
}

static climb_vec shimmy_contact(const struct zclimb_state *s, double start, double *mix)
{
    climb_vec edge = climb_sub(s->ledge.last, s->ledge.first);
    double length = sqrt(climb_dot(edge, edge));
    double margin = climb_ledge_margin(s);
    double span = length - 2 * margin;
    double steps = climb_shimmy_stages(span, margin);
    double stage = steps * fmax(0, fmin(1, (s->progress * length - margin) / span));
    double u = fmax(0, fmin(1, (stage - floor(stage) - start) / .32));
    *mix = u;
    double along = margin + (floor(stage) + u * u * (3 - 2 * u)) * span / steps;
    return climb_lerp(s->ledge.first, s->ledge.last, along / length);
}

static void ledge_contacts(const struct zclimb_world *w, const struct zclimb_state *s, struct zclimb_pose *pose)
{
    double left, right;
    climb_vec l = shimmy_contact(s, .12, &left);
    climb_vec r = shimmy_contact(s, .56, &right);
    bool left_locked = left == 0 || left == 1;
    bool right_locked = right == 0 || right == 1;
    double spread = climb_ledge_margin(s) * .8;
    pose->left_hand = anchor(l, s->tangent, -spread, s->normal, left_locked);
    pose->right_hand = anchor(r, s->tangent, spread, s->normal, right_locked);
    const struct zcol_aabb *wall = climb_ledge_face(w, &s->ledge);
    l.y = r.y = s->bottom.y + .25f * s->height;
    if (wall && l.y >= wall->min.y && l.y <= wall->max.y) {
        pose->left_foot = anchor(r, s->tangent, -spread, s->normal, right_locked);
        pose->right_foot = anchor(l, s->tangent, spread, s->normal, left_locked);
    }
}

static void box_contacts(const struct zclimb_world *w, const struct zclimb_state *s,
    struct zclimb_pose *pose)
{
    if (s->mode == ZCLIMB_STAIR_STEP || s->phase > ZCLIMB_TRAVERSE) return;
    climb_vec up = {0, 1, 0};
    double spread = s->radius * .6;
    pose->left_hand = anchor(s->rim, s->tangent, -spread, up, true);
    pose->right_hand = anchor(s->rim, s->tangent, spread, up, true);
    const struct zclimb_ledge rim = {
        pose->left_hand.point, pose->right_hand.point, s->normal
    };
    bool present = climb_ledge_face(w, &rim) != NULL;
    pose->left_hand.planted = pose->right_hand.planted = present;
}

struct zclimb_pose climb_pose(const struct zclimb_world *w, const struct zclimb_state *s)
{
    const climb_vec up = {0, 1, 0};
    double yaw = atan2(s->normal.x, s->normal.z) * .5;
    struct zclimb_pose p = {
        .mode = s->mode, .phase = s->phase, .bottom = s->bottom,
        .pelvis = {
            .t = {s->bottom.x, s->bottom.y + .5f * s->height, s->bottom.z},
            .r = {0, sin(yaw), 0, cos(yaw)}, .s = {1, 1, 1}
        },
        .character_state = s->grounded ? ZCHAR_IDLE : ZCHAR_FALL,
        .grounded = s->grounded, .edge_stop = s->edge_stop
    };
    double spread = s->radius * .6;
    bool feet_planted = s->grounded && s->phase != ZCLIMB_APPROACH;
    p.left_foot = anchor(s->bottom, s->tangent, -spread, up, feet_planted);
    p.right_foot = anchor(s->bottom, s->tangent, spread, up, feet_planted);
    climb_vec hands = {s->bottom.x, s->bottom.y + .78f * s->height, s->bottom.z};
    p.left_hand = anchor(hands, s->tangent, -spread, s->normal, false);
    p.right_hand = anchor(hands, s->tangent, spread, s->normal, false);
    if (s->phase < ZCLIMB_ATTACH || s->phase > ZCLIMB_TOP_OUT) return p;
    if (s->mode == ZCLIMB_LADDER) {
        if (s->phase <= ZCLIMB_TRAVERSE) ladder_contacts(s, &p);
    } else if (s->mode == ZCLIMB_LEDGE_SHIMMY) {
        ledge_contacts(w, s, &p);
    } else {
        box_contacts(w, s, &p);
    }
    return p;
}
