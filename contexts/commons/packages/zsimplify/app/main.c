// SPDX-License-Identifier: Apache-2.0
// Purpose: Demonstrate reduction and parent bounds.
#include "zsimplify/zsimplify.h"
#include <inttypes.h>
#include <stdio.h>

int main(void)
{
    zsim_point p[] = {{{0,0,0}},{{2,0,0}},{{2,2,0}},{{0,2,0}},{{1,1,0}}};
    zsim_face f[] = {{{0,1,4}},{{1,2,4}},{{2,3,4}},{{3,0,4}}};
    zsim_work work[5];
    zsim_mesh m = {p,5,f,4,NULL,work,5};
    zsim_result r;
    zsim_cluster leaf, parent;
    if (!zsim_leaf(p,5,&leaf) || !zsim_simplify(&m,2,8,&r) || !r.reached ||
        !zsim_parent(&leaf,1,r.peak_qem,r.distance_bound,&parent)) return 1;
    printf("triangles=%zu peak_qem=%g parent_error=%g digest=%016" PRIx64 "\n",
           m.triangles,r.peak_qem,parent.error,zsim_digest(&m));
    return 0;
}
