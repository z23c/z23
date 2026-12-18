/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zacousticray/zacousticray.h"
#include <stdio.h>

int main(void)
{
    zar_times t;
    zar_stereo e;
    if (!zar_rt60(120,148,0.3,&t) || !zar_head(1,0.0875,343,2000,&e)) return 1;
    printf("RT60 %.3f s (Sabine), %.3f s (Eyring)\n",t.sabine,t.eyring);
    printf("ITD %.1f us, gains %.3f L %.3f R, edge loss %.2f dB\n",
           e.itd*1e6,e.left,e.right,zar_loss_db(3,4,0.2,0.17));
    return 0;
}
