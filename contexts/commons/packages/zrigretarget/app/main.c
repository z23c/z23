/* SPDX-License-Identifier: Apache-2.0 */
#include <stdio.h>
#include <zrigretarget/zrigretarget.h>

int main(void) {
    zrr_vec contact = {0.25, 0, 0}, foot;
    zrr_chain chain = {
        .hip = {0, 0.8, 0}, .pole = {0, 0, 1}, .upper = 0.5, .lower = 0.5, .max_bend_rad = 3};
    zrr_solution leg;
    if (!zrr_foot_lock((zrr_vec){0.3, 0, 0}, contact, 1, &foot) ||
        !zrr_warp(chain.hip, chain.hip, (zrr_vec){0.1, 0.8, 0}, 1, 0, 1, &chain.hip)) {
        fputs("Invalid contact or warp window\n", stderr);
        return 1;
    }
    chain.target = foot;
    if (!zrr_ik(&chain, &leg)) {
        fputs("Invalid leg geometry\n", stderr);
        return 1;
    }
    printf("Ankle (m) %.6f %.6f %.6f, bend %.6f rad\n", leg.ankle.x, leg.ankle.y, leg.ankle.z,
           leg.bend_rad);
    return 0;
}
