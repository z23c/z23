/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "sky_combat/aurora_nav.h"
#include "sky_combat/aurora_dialogue.h"
#include <math.h>

/* logic/scene.json, glTF metres, full extents in manifest order. */
const aurora_box aurora_boxes[AURORA_BOX_COUNT] = {
    {"Deck", {0,-0.125,0}, {25.2,0.25,24.2}},
    {"Soffit", {0,8.65,0}, {25.2,0.5,24.2}},
    {"Side_-1", {-12.31,4.2,0}, {1.24,8.4,24}},
    {"End_-1", {0,4.2,11.78}, {25,8.4,1.08}},
    {"Side_1", {12.31,4.2,0}, {1.24,8.4,24}},
    {"End_1", {0,4.2,-11.78}, {25,8.4,1.08}},
    {"Console_AW", {-5.6,0.757,-5.45}, {8.25,1.514,1.08}},
    {"Seat_AW_1", {-2.6,0.65,-4.42826}, {0.852,1.3,0.895}},
    {"Seat_AW_2", {-4.6,0.65,-4.43502}, {0.852,1.3,0.895}},
    {"Seat_AW_3", {-6.6,0.65,-4.52533}, {0.852,1.3,0.895}},
    {"Seat_AW_4", {-8.6,0.65,-4.43651}, {0.852,1.3,0.895}},
    {"Console_AE", {5.6,0.757,-5.45}, {8.25,1.514,1.08}},
    {"Seat_AE_1", {2.6,0.65,-4.5471}, {0.852,1.3,0.895}},
    {"Seat_AE_2", {4.6,0.65,-4.47429}, {0.852,1.3,0.895}},
    {"Seat_AE_3", {6.6,0.65,-4.49206}, {0.852,1.3,0.895}},
    {"Seat_AE_4", {8.6,0.65,-4.45021}, {0.852,1.3,0.895}},
    {"Console_BW", {-5.6,0.757,-1.85}, {8.25,1.514,1.08}},
    {"Seat_BW_1", {-2.6,0.65,-0.85935}, {0.852,1.3,0.895}},
    {"Seat_BW_2", {-4.6,0.65,-0.78065}, {0.852,1.3,0.895}},
    {"Seat_BW_3", {-6.6,0.65,-0.85831}, {0.852,1.3,0.895}},
    {"Seat_BW_4", {-8.6,0.65,-0.88874}, {0.852,1.3,0.895}},
    {"Console_BE", {5.6,0.757,-1.85}, {8.25,1.514,1.08}},
    {"Seat_BE_1", {2.6,0.65,-0.80232}, {0.852,1.3,0.895}},
    {"Seat_BE_2", {4.6,0.65,-0.79494}, {0.852,1.3,0.895}},
    {"Seat_BE_3", {6.6,0.65,-0.93146}, {0.852,1.3,0.895}},
    {"Seat_BE_4", {8.6,0.65,-0.77034}, {0.852,1.3,0.895}},
    {"Console_CW", {-5.6,0.757,1.75}, {8.25,1.514,1.08}},
    {"Seat_CW_1", {-2.6,0.65,2.8066}, {0.852,1.3,0.895}},
    {"Seat_CW_2", {-4.6,0.65,2.79997}, {0.852,1.3,0.895}},
    {"Seat_CW_3", {-6.6,0.65,2.64935}, {0.852,1.3,0.895}},
    {"Seat_CW_4", {-8.6,0.65,2.74033}, {0.852,1.3,0.895}},
    {"Console_CE", {5.6,0.757,1.75}, {8.25,1.514,1.08}},
    {"Seat_CE_1", {2.6,0.65,2.68495}, {0.852,1.3,0.895}},
    {"Seat_CE_2", {4.6,0.65,2.69732}, {0.852,1.3,0.895}},
    {"Seat_CE_3", {6.6,0.65,2.80792}, {0.852,1.3,0.895}},
    {"Seat_CE_4", {8.6,0.65,2.83498}, {0.852,1.3,0.895}},
    {"Console_DW", {-5.6,0.757,5.35}, {8.25,1.514,1.08}},
    {"Seat_DW_1", {-2.6,0.65,6.25507}, {0.852,1.3,0.895}},
    {"Seat_DW_2", {-4.6,0.65,6.34468}, {0.852,1.3,0.895}},
    {"Seat_DW_3", {-6.6,0.65,6.32545}, {0.852,1.3,0.895}},
    {"Seat_DW_4", {-8.6,0.65,6.29608}, {0.852,1.3,0.895}},
    {"Console_DE", {5.6,0.757,5.35}, {8.25,1.514,1.08}},
    {"Seat_DE_1", {2.6,0.65,6.33785}, {0.852,1.3,0.895}},
    {"Seat_DE_2", {4.6,0.65,6.29839}, {0.852,1.3,0.895}},
    {"Seat_DE_3", {6.6,0.65,6.35398}, {0.852,1.3,0.895}},
    {"Seat_DE_4", {8.6,0.65,6.36184}, {0.852,1.3,0.895}},
    {"NPC_PIP", {-1.024,1.115,7.91}, {0.835,1.503,0.799}},
    {"NPC_ASTRA", {1.025,1.115,4.19}, {0.835,1.503,0.799}},
    {"NPC_SOL", {-1.025,1.115,0.59}, {0.835,1.503,0.799}},
    {"NPC_TERRA", {1.025,1.115,-3.0}, {0.835,1.503,0.799}},
};

/* Project the rounded Minkowski boundary onto the moving axis at a
 * fixed transverse coordinate. The deck and soffit are tangent or above. */
static double clearance(const aurora_box *b, bool along_x, double transverse)
{
    if (b->center.y + b->size.y/2 <= 0 || b->center.y - b->size.y/2 >= AURORA_HEIGHT)
        return -1;
    double gap = along_x ? fabs(transverse - b->center.z) - b->size.z/2 :
                           fabs(transverse - b->center.x) - b->size.x/2;
    if (gap >= AURORA_RADIUS) return -1;
    gap = fmax(gap, 0);
    return (along_x ? b->size.x : b->size.z)/2 +
           sqrt(AURORA_RADIUS*AURORA_RADIUS - gap*gap);
}

bool aurora_walkable(double x, double z)
{
    if (!(fabs(x) <= aurora_boxes[0].size.x/2 && fabs(z) <= aurora_boxes[0].size.z/2))
        return false;
    for (int i = 0; i < AURORA_BOX_COUNT; ++i) {
        const aurora_box *b = &aurora_boxes[i];
        if (fabs(x-b->center.x) < clearance(b, true, z) - 1e-10) return false;
    }
    return true;
}

static double slide(bool along_x, double start, double transverse, double delta)
{
    double end = start + delta;
    for (int i = 0; i < AURORA_BOX_COUNT; ++i) {
        const aurora_box *b = &aurora_boxes[i];
        double extent = clearance(b, along_x, transverse);
        if (extent < 0) continue;
        double center = along_x ? b->center.x : b->center.z;
        end = start < center ? fmin(end, center-extent) : fmax(end, center+extent);
    }
    return end;
}

bool aurora_jump(aurora_player *p, int point)
{
    if (!p || point < 0 || point > AURORA_GUIDES) return false;
    *p = (aurora_player){.z = 9.55};
    if (point) {
        const aurora_guide *g = &aurora_guides[point-1];
        p->x = g->approach.x;
        p->z = g->approach.z;
        double dx = p->x-g->focus.x, dz = p->z-g->focus.z;
        p->yaw = atan2(dx, dz);
        p->pitch = atan2(g->focus.y-AURORA_EYE, hypot(dx, dz));
    }
    return true;
}

void aurora_step(aurora_player *p, aurora_input in, double dt)
{
    if (!p || !isfinite(dt) || dt < 0 || !isfinite(in.mouse_dx) || !isfinite(in.mouse_dy))
        return;
    dt = fmin(dt, 1);
    p->yaw = remainder(p->yaw + (in.left-in.right)*dt*1.8 - in.mouse_dx*.003, 2*acos(-1));
    p->pitch = fmax(-1.5, fmin(1.5, p->pitch + (in.up-in.down)*dt*1.5 - in.mouse_dy*.003));
    double x = in.d-in.a, z = in.w-in.s;
    if ((!x && !z) || !dt) return;
    double distance = (in.shift ? 4.8 : 2.43)*dt;
    int steps = (int)ceil(distance/.05);
    double scale = distance/(steps*hypot(x,z));
    double dx = (x*cos(p->yaw) - z*sin(p->yaw))*scale;
    double dz = (-x*sin(p->yaw) - z*cos(p->yaw))*scale;
    for (int i = 0; i < steps; ++i) {
        p->x = slide(true, p->x, p->z, dx);
        p->z = slide(false, p->z, p->x, dz);
    }
}
