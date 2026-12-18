/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zcuephys/zcuephys.h"
#include <inttypes.h>
#include <stdio.h>

int main(void)
{
    zc_table t;
    zc_cue cue={.mass=.55,.end_mass=.012,.speed=6,.a=.001};
    if (!zc_rack(&t,ZC_NINE) || !zc_strike(&t,0,&cue)) return 1;
    double initial=zc_energy(&t);
    if (!zc_advance(&t,8)) return 1;
    unsigned sunk=0;
    for (unsigned i=0; i<t.count; ++i) sunk+=t.balls[i].pocket!=0;
    printf("9-ball break %.6f J -> %.6f J, %u sunk, %016" PRIx64 "\n",
           initial,zc_energy(&t),sunk,zc_digest(&t));
    return 0;
}
