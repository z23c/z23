/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZCAMRIG_ROOM_H
#define ZCAMRIG_ROOM_H

#include "zcamrig/zcamrig.h"

/* Room and split doorway, corridor to +Z, then the open road. */
static const struct zcol_aabb room[] = {
    {{-3, -0.3f, -3}, {3, 0, 7.5f}},
    {{-3, 2.65f, -3}, {3, 3, 7.5f}},
    {{-3, 0, -3}, {-2.5f, 2.65f, 2.5f}},
    {{2.5f, 0, -3}, {3, 2.65f, 2.5f}},
    {{-2.5f, 0, -3}, {2.5f, 2.65f, -2.5f}},
    {{-2.5f, 0, 2.3f}, {-1.0f, 2.65f, 2.5f}},
    {{1.0f, 0, 2.3f}, {2.5f, 2.65f, 2.5f}},
    {{-1.3f, 0, 2.5f}, {-1.0f, 2.65f, 7.5f}},
    {{1.0f, 0, 2.5f}, {1.3f, 2.65f, 7.5f}},
    {{-8, -0.3f, 7.5f}, {8, 0, 120}}
};
#define ROOM_COUNT (sizeof(room) / sizeof(room[0]))
#define ROOM_PI 3.14159265358979323846

#endif
