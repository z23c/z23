// SPDX-License-Identifier: Apache-2.0
#include <zgarment/zgarment.h>
#include <stdio.h>

int main(void)
{
    static zgrm_world w;
    static zgrm_work work;
    w.count = 8;
    w.iterations = 12;
    w.substeps = 4;
    w.gravity.y = -9.81;
    w.wind.x = 6;
    w.strand_drag = .001;
    w.damping = 3;
    for (unsigned i=0; i<w.count; ++i) {
        w.point[i].mass = .002;
        w.point[i].x.y = -.04*i;
        if (i)
            w.link[w.links++] = (zgrm_link){ZGRM_EDGE,i-1,i,0,0,.04,1e-7};
    }
    w.point[0].pinned = true;
    for (unsigned i=0; i<120; ++i)
        if (!zgrm_step(&w,&work,1.0/60)) {
            fprintf(stderr,"Strand step %u failed\n",i);
            return 1;
        }
    printf("Strand tip downwind displacement %.6f m\n",w.point[7].x.x);
    return w.point[7].x.x > 0 ? 0 : 1;
}
