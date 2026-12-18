/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

enum zcontract_err zhandik_default_hand(struct zhandik_finger fingers[ZHANDIK_DIGITS])
{
    if (!fingers) return ZCONTRACT_INVALID_ARG;
    fingers[ZHANDIK_THUMB]  = (struct zhandik_finger){{-.035,-.005,.012}, {.035,.028,.024}, .004,.006};
    fingers[ZHANDIK_INDEX]  = (struct zhandik_finger){{-.024,0,-.018}, {.038,.023,.018}, .004,.006};
    fingers[ZHANDIK_MIDDLE] = (struct zhandik_finger){{-.008,0,-.022}, {.041,.025,.018}, .004,.006};
    fingers[ZHANDIK_RING]   = (struct zhandik_finger){{ .009,0,-.020}, {.039,.024,.017}, .004,.006};
    fingers[ZHANDIK_PINKY]  = (struct zhandik_finger){{ .024,0,-.015}, {.034,.020,.016}, .004,.006};
    return ZCONTRACT_OK;
}

struct finger_preset { double proximal, middle, distal, yaw; };

static struct finger_preset preset(enum zhandik_grasp grasp, unsigned digit)
{
    static const struct finger_preset thumb[] = {
        {0,0,0,28}, {22,65,49,16}, {26,61,49,-35}, {24,65,49,-14}, {0,0,0,28}
    };
    static const struct finger_preset index[] = {
        {0,0,0,0}, {62,100,67,0}, {40,85,56.95,-12}, {52,100,67,12}, {0,0,0,0}
    };
    static const struct finger_preset others[] = {
        {0,0,0,0}, {62,100,67,0}, {0,0,0,0}, {52,100,67,0}, {0,0,0,0}
    };
    if (digit == ZHANDIK_THUMB) return thumb[grasp];
    if (digit == ZHANDIK_INDEX) return index[grasp];
    struct finger_preset p = others[grasp];
    if (grasp == ZHANDIK_SPHERICAL) p.yaw = -6.0 * (digit - ZHANDIK_MIDDLE);
    return p;
}

void hand_paths(const struct zhandik_request *r, struct hand_path paths[ZHANDIK_DIGITS])
{
    double mirror = r->side == ZHANDIK_RIGHT ? 1 : -1;
    double rad = HAND_PI / 180;
    for (unsigned i = 0; i < ZHANDIK_DIGITS; ++i) {
        struct finger_preset p = preset(r->grasp, i);
        double yaw = preset(ZHANDIK_OPEN, i).yaw;
        struct hand_path path = {
            .finger = &r->fingers[i], .flex = {p.proximal*rad, p.middle*rad, p.distal*rad},
            .open_yaw = mirror*yaw*rad, .yaw_delta = mirror*(p.yaw-yaw)*rad, .mirror = mirror
        };
        double angular_speed = fabs(path.yaw_delta);
        for (unsigned j = 0; j < ZHANDIK_JOINTS; ++j) {
            angular_speed += path.flex[j];
            path.speed += angular_speed * path.finger->length_m[j];
        }
        paths[i] = path;
    }
}

void hand_fk(const struct hand_path *p, double t, struct hand_chain *out)
{
    vec base = p->finger->base;
    out->point[0] = (vec){p->mirror*base.x, base.y, base.z};
    double yaw = p->open_yaw + t*p->yaw_delta;
    double sy = sin(yaw), cy = cos(yaw), flex = 0;
    for (unsigned j = 0; j < ZHANDIK_JOINTS; ++j) {
        double angle = p->flex[j] * t;
        flex += angle;
        vec axis = {-sy*cos(flex), -sin(flex), -cy*cos(flex)};
        out->point[j + 1] = add(out->point[j], scale(axis, p->finger->length_m[j]));
        double sx = -sin(angle / 2), cx = cos(angle / 2);
        double half_yaw = j == 0 ? yaw / 2 : 0;
        double hy = sin(half_yaw), hw = cos(half_yaw);
        out->local[j] = (zanim_quat){(float)(hw*sx), (float)(hy*cx),
                                     (float)(-hy*sx), (float)(hw*cx)};
    }
}
