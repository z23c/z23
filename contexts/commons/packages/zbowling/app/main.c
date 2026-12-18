// SPDX-License-Identifier: Apache-2.0
#include <inttypes.h>
#include <stdio.h>
#include <zbowling/zbowling.h>

int main(void) {
    zbwl_lane lane;
    if (!zbwl_init(&lane, ZBWL_OIL_HOUSE, ZBWL_DEFAULT_BALL) ||
        !zbwl_launch_ball(&lane, .12, .042, 8, 290, -30, 5) || !zbwl_step(&lane, 5)) {
        fputs("Shot failed.\n", stderr);
        return 1;
    }
    printf("%d down, %u ball contacts, %u pin contacts, %u kickbacks, digest %016" PRIx64 "\n",
           10 - zbwl_pins_standing(&lane), lane.ball_hits, lane.pin_hits, lane.kickbacks,
           zbwl_digest(&lane));
    return 0;
}
