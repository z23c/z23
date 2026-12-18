// SPDX-License-Identifier: Apache-2.0
#include "shots.h"
#include <stdio.h>

int main(void) {
    Game w;
    printf("8-ball draw distance %.3f m\n", -straight(&w, -.5));
    printf("Elevated curve %.3f m\n", curve(&w));
    double running = rebound(-100), check = rebound(100);
    printf("Running %.2f, check %.2f, difference %.2f degrees\n", running, check, running - check);
    printf("Cut throw %.2f degrees\n", deflection(acos(-1) / 6, 0));
    zbil_init(&w, ZBIL_MODE_NINEBALL, 17);
    Shot s = cue(7, 0, 0);
    if (!zbil_strike(&w, &s))
        return 1;
    zbil_step(&w, 40);
    printf("9-ball break %s\n", w.report.summary);
    zbil_init(&w, ZBIL_MODE_SNOOKER, 17);
    if (!pot(&w, 1) || !pot(&w, 21))
        return 1;
    printf("Snooker red + black, break %u, black respotted at %.3f m\n", w.current_break,
           w.balls[21].pos[0]);
    return w.current_break != 8;
}
