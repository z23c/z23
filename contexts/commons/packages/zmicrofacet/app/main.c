/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zmicrofacet/zmicrofacet.h"
#include <stdio.h>

int main(void)
{
    zm_table t;
    zm_vec o = {0.8,0,0.6}, i = {-0.8,0,0.6}, h;
    zm_ggx a = {0.3,0.6};
    if (!zm_prepare(&t,0.5) || !zm_sample(a,o,0.25,0.75,&h)) return 1;
    printf("E %.6f  average %.6f  multiple %.6f  layered %.6f  pdf %.6f\n",
           zm_albedo(&t,o.z), t.average, zm_ms(&t,o.z,i.z,1),
           zm_layer(&t,o,i,0.8,0.2,0.1), zm_pdf(a,o,h));
    return 0;
}
