/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zcharacter/zcharacter.h"

#include <stdio.h>

static const char *const state_names[] = {
    "IDLE", "WALK", "RUN", "JUMP", "FALL", "SLIDE", "CROUCH"
};

static uint64_t customized_avatar(void)
{
    static const double body_scale[] = {1.05, 1.0, 1.05};
    static const double item_scale[] = {1.0, 1.0, 1.0};
    static const uint8_t body_color[] = {40, 90, 160, 255};
    static const uint8_t trim_color[] = {220, 180, 60, 255};
    struct zchar_avatar avatar;
    zchar_avatar_init(&avatar);
    if (!zchar_avatar_set_traits(&avatar, body_scale, body_color) ||
        !zchar_avatar_set_slot(&avatar, "backpack", "trail_pack",
                               ZCHAR_EQUIPMENT, item_scale, trim_color) ||
        !zchar_avatar_set_slot(&avatar, "head", "visor", ZCHAR_COSMETIC,
                               item_scale, trim_color))
        return 0;
    return zchar_avatar_digest(&avatar);
}

int main(void)
{
    static const struct zchar_plane floor = {{0.0, 1.0, 0.0}, 0.0};
    static const struct zchar_aabb boxes[] = {
        {{1.0, 0.0, -2.0}, {4.0, 0.25, 2.0}},
        {{-2.0, 2.35, -2.0}, {12.0, 2.6, 2.0}}
    };
    struct zchar_world world = {boxes, 2, &floor, 1};
    struct zchar_controller controller;
    zchar_controller_init(&controller, 0.35, 1.8);
    bool climbed = false;
    bool ran = false;
    bool bonked = false;
    bool valid = true;
    for (int tick = 0; tick < 240; ++tick) {
        struct zchar_input input = {0};
        input.move[0] = 1.0;
        input.run = tick >= 60 && tick < 180;
        input.jump = tick == 120;
        if (!zchar_step(&controller, &input, &world, 1.0 / 60.0)) {
            valid = false;
            break;
        }
        if (controller.position[0] > 1.0 && controller.position[1] >= 0.249999)
            climbed = true;
        if (controller.state == ZCHAR_RUN)
            ran = true;
        if (controller.ceiling_hit)
            bonked = true;
    }
    uint64_t digest = customized_avatar();
    if (!valid || !climbed || !ran || !bonked || !controller.grounded || !digest) {
        fprintf(stderr,
                "zcharacter demo failed: valid=%d climbed=%d ran=%d bonked=%d\n",
                valid, climbed, ran, bonked);
        return 1;
    }
    printf("zcharacter: x=%.3f y=%.3f state=%s appearance=%016llx\n",
           controller.position[0], controller.position[1],
           state_names[controller.state], (unsigned long long)digest);
    return 0;
}
