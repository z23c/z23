/* Copyright 2026 Rhett Creighton. */
#include "zbdpt/zbdpt.h"
#include <stdio.h>

int main(void)
{
    zb_scene panels = {.count=2, .depth=2, .face={
        {.origin={0,0,0}, .u={1,0,0}, .v={0,1,0}},
        {.origin={0,0,1}, .u={0,1,0}, .v={1,0,0}, .emission=1}
    }};
    uint64_t state = 42;
    double sum = 0;
    for (int i = 0; i < 10000; ++i) {
        zb_sample sample;
        if (!zb_trace(&panels,&state,&sample)) return 1;
        sum += sample.bdpt;
    }
    printf("Unit square view factor %.6f\n",sum/10000);
    return 0;
}
