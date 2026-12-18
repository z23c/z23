/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zhairbrdf/zhairbrdf.h"
#include <stdio.h>

int main(void)
{
    zhair_model m;
    zhair_params a = {.eta=1.55, .h=0.2, .alpha=0.035, .beta_m=0.3, .beta_n=0.4};
    const double pigments[][2] = {{2,0},{0.5,0.1},{0.05,0.02},{0.1,0.6},{0,0}};
    const char *names[] = {"black","brown","blonde","auburn","white"};
    for (int j = 0; j < 5; ++j) {
        zhair_sample s;
        double u[] = {0.5,0.3,0.7,0.25};
        if (!zhair_melanin(pigments[j][0],pigments[j][1],&a.sigma) ||
            !zhair_init(&m,a) || !zhair_draw(&m,(zhair_dir){0.2,0},u,&s)) return 1;
        printf("%s TT direction RGB %.6f %.6f %.6f pdf %.6f\n", names[j],
               s.result.value.c[0],s.result.value.c[1],s.result.value.c[2],s.result.pdf);
    }
    return 0;
}
