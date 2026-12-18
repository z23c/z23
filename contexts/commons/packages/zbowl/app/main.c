// SPDX-License-Identifier: Apache-2.0
#include <zbowl/zbowl.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>

int main(void)
{
    zb_spec spec = {
        .radius = 0.108, .density = 1150, .axes = {0.065, 0.045, 0.035}, .core_density = 2900};
    zb_ball b;
    zb_lane lane;
    double w = 350 * acos(-1) / 30 / sqrt(2);
    zb_state s = {.orientation.w = 1, .omega = {w, 0, w}, .velocity = {0.32, 0, 7.4}};
    if (!zbowl_build(&spec, &b) || !zbowl_pattern(&lane, ZB_SHORT_35FT))
        return 1;
    s.position.y = b.radius;
    double widest = 0;
    // Hand off one step before the earliest possible head-pin contact.
    double deck = 18.288 - b.radius - 0.0605 - 0.001 * s.velocity.z;
    while (s.position.z < deck) {
        if (!zbowl_step(&b, &s, &lane, (zb_vec){0}, (zb_vec){0}, 0.001))
            return 1;
        widest = fmax(widest, s.position.x);
    }
    printf("RG %.6f m, hook %.3f boards, slip %.6f m/s, flare %.6f rad, digest %016" PRIx64 "\n",
           b.rg, (widest - s.position.x) * 39 / 1.054, zbowl_slip(&b, &s), s.flare,
           zbowl_digest(&s));
    zb_pin pins[ZB_PINS];
    if (!zbowl_rack(pins))
        return 1;
    for (int i = 0; i < 300; ++i)
        if (!zbowl_impact(&b, &s, pins, 0.7, 0.001))
            return 1;
    int moving = 0;
    for (int i = 0; i < ZB_PINS; ++i)
        moving += hypot(pins[i].vx, pins[i].vz) > 0.01;
    printf("Moving pins after 0.3 s: %d\n", moving);
    return 0;
}
