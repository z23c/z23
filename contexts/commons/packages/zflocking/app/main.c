/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zflocking/zflocking.h"
#include <inttypes.h>
#include <stdio.h>

int main(void)
{
    zf_workspace work;
    zf_agent a[] = {{.position={-4,0,0},.goal={4,0,0},.radius=.4},
                    {.position={4,0,0},.goal={-4,0,0},.radius=.4}};
    zf_motion motion = {.05,2,3,.4,.22};
    uint64_t h = UINT64_C(14695981039346656037);
    for (int i=0; i<240; ++i) {
        if (!zf_orca(&work,a,2,motion,2,NULL,0)) return 1;
        h = zf_digest(h,a,2);
    }
    printf("Final x coordinates %.3f %.3f, digest %016" PRIx64 "\n",
           a[0].position.x,a[1].position.x,h);
    return 0;
}
