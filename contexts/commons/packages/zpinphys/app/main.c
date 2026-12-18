/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "zpinphys/zpinphys.h"
#include <inttypes.h>
#include <stdio.h>

int main(void)
{
    zp_deck d;
    if (!zp_setup(&d,ZP_SPACING,7.1,.105,(zp_vec){-.65,9,0})) return 1;
    for (int i=0; i<100; ++i)
        if (!zp_step(&d,.01)) return 1;
    unsigned mask=zp_standing(&d);
    printf("cm %.6f m, standing %03x, score %d, contacts %" PRIu64
           "/%" PRIu64 "/%" PRIu64 ", digest %016" PRIx64 "\n",
           d.pin.cm,mask,zp_classify(mask,1),d.audit.ball_hits,d.audit.pin_hits,
           d.audit.wall_hits,zp_digest(&d));
    return 0;
}
