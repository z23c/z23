/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zbowldelivery/zbowldelivery.h"
#include <inttypes.h>
#include <stdio.h>

int main(void)
{
    struct zbd_world world;
    struct zbd_bowler_spec spec;
    const struct zbd_script cranker = {-35, 78, 88};
    if (zbd_default_spec(7.257, &spec) != ZCONTRACT_OK ||
        zbd_init(&world, &spec) != ZCONTRACT_OK) return 1;
    puts("Five-step right-handed power delivery");
    printf("%.4f s  %s\n", 0.0, zbd_phase_name(world.arm.phase));
    for (int i = 0; i < 1440; ++i) {
        const enum zbd_phase previous = world.arm.phase;
        const unsigned previous_step = world.approach_step;
        if (zbd_step_scripted(&world, &cranker, ZBD_SUBSTEP_S) != ZCONTRACT_OK) return 1;
        if (previous_step != world.approach_step)
            printf("%.4f s  approach step %u\n", (double)world.tick * ZBD_SUBSTEP_S,
                   world.approach_step);
        if (previous != world.arm.phase)
            printf("%.4f s  %s\n", (double)world.tick * ZBD_SUBSTEP_S,
                   zbd_phase_name(world.arm.phase));
    }
    if (world.arm.phase != ZBD_PHASE_FOLLOW_THROUGH) return 1;
    const struct zbd_release_handoff r = world.release;
    uint64_t digest;
    if (zbd_world_digest(&world, &digest) != ZCONTRACT_OK) return 1;
    printf("Backswing apex %.3f deg   Peak grip %.3f N\n"
           "Release %.3f m/s   Loft %+.3f deg at %.3f m   Spin %.3f RPM\n"
           "Axis rotation %.3f deg   Axis tilt %+.3f deg   Board %.3f\n"
           "Digest %016" PRIx64 "\n",
           r.backswing_apex_deg, r.peak_grip_force_n, r.speed_mps, r.loft_deg,
           r.loft_height_m, r.rev_rpm, r.axis_rotation_deg, r.axis_tilt_deg, r.start_board, digest);
}
