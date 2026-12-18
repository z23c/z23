/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zvoronoifrac/zvoronoifrac.h"
#include <stdio.h>

int main(void)
{
    zvf_body block = {.high={2,2,2}};
    zvf_vec sites[8];
    static zvf_shard pieces[8];
    size_t n = zvf_seed(&block,(zvf_vec){1,1,1},1,10,2,42,sites,8);
    if (!zvf_fracture(&block,sites,n,pieces,8)) return 1;
    for (size_t i=0; i<n; ++i) {
        printf("Shard %zu volume %.8f\n",i,pieces[i].volume);
        for (size_t j=0; j<i; ++j)
            if (pieces[i].area[j]>0)
                printf("  Contact with %zu area %.8f\n",j,pieces[i].area[j]);
    }
    return 0;
}
