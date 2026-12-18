// SPDX-License-Identifier: Apache-2.0
#include "zmultigrid/zmultigrid.h"
#include <inttypes.h>
#include <math.h>
#include <stdio.h>

int main(void)
{
    enum { n=16, count=256, len=19*19 };
    zmg_particle p[count];
    zmg_face faces[len];
    double work[1024], peak=0;
    for (int i=0; i<count; ++i)
        p[i]=(zmg_particle){.x={0.08+(i%16)*0.022,0.1+(i/16)*0.05},.mass=1};
    for (int step=0; step<60; ++step) {
        double d;
        if (!zmg_step(n,faces,len,p,count,0.006,-9.81,0.9,work,1024,&d)) {
            fprintf(stderr,"projection failed at step %d\n",step);
            return 1;
        }
        peak=fmax(peak,d);
    }
    printf("steps=60 particles=256 peak=%.9g digest=%016" PRIx64 "\n",
           peak,zmg_digest(p,count));
    return peak>=1e-4;
}
