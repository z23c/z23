/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zbilateral/zbilateral.h"
#include <inttypes.h>
#include <stdio.h>

int main(void)
{
    enum { width = 16, pixels = width*width };
    zb_sample input[pixels];
    zb_pixel frames[2][pixels];
    zb_vec reference[pixels];
    zb_config c = zb_defaults(width,width);
    for (int k = 0; k < 8; ++k) {
        for (int i = 0; i < pixels; ++i) {
            double v = 6 + ((i+i/width+k)%2 ? 1 : -1);
            input[i] = (zb_sample){{v,v,v},{0,0,1},2,0,0};
            reference[i] = (zb_vec){6,6,6};
        }
        zb_pixel *out = frames[k%2];
        if (!zb_filter(c,pixels,input,k ? frames[1-k%2] : NULL,out))
            return 1;
        zb_metrics m;
        if (!zb_measure(c,pixels,input,out,reference,&m))
            return 1;
        printf("frame %d  RMSE %.8g  variance %.8g -> %.8g  %016" PRIx64 "\n",
               k+1,m.rmse,m.input_variance,m.output_variance,m.digest);
    }
    return 0;
}
