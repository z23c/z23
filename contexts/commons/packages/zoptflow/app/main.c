/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zoptflow/zoptflow.h"
#include <stdio.h>

int main(void)
{
    enum { W = 32, N = W*W };
    double a[N], b[N], work[2*N];
    zoptflow_vector flow[N];
    for (int i = 0; i < N; ++i) {
        double x = i%W-16, y = i/W-16;
        a[i] = x*x + y*y;
        b[i] = (x-1)*(x-1) + (y+1)*(y+1);
    }
    zoptflow_pair images = {W,W,a,b,N};
    zoptflow_options options = {2,4,10,0.01};
    if (!zoptflow_lk(images,options,flow,N,work,2*N)) return 1;
    zoptflow_vector center = flow[N/2+W/2];
    printf("Center displacement (%+.3f, %+.3f) px, confidence %.3f\n",
           center.dx,center.dy,center.confidence);
    return 0;
}
