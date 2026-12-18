// SPDX-License-Identifier: Apache-2.0
#include "zfacial/zfacial.h"
#include <math.h>
#include <stdio.h>

int main(void)
{
    zfac_gaze gaze = {0};
    zfac_speech speech = {0};
    float pcm[320];
    for (int i = 0; i < 320; ++i)
        pcm[i] = (float)(.45 * sin(6.283185307179586 * i / 64));
    for (int frame = 0; frame < 50; ++frame) {
        if (!zfac_sync(&speech, pcm, 320, 16000) ||
            !zfac_track(&gaze, (zfac_vec){0}, (zfac_vec){1, 0, 0}, .02))
            return 1;
    }
    zfac_pose p = zfac_preset(ZFAC_JOY);
    p.w[ZFAC_JAW_OPEN] = .6 * speech.w[ZFAC_AA];
    p.w[ZFAC_BLINK_L] = p.w[ZFAC_BLINK_R] = gaze.blink;
    zfac_morph m = {0, ZFAC_JAW_OPEN, ZFAC_SMILE_L, {{0, -.1, 0}, {0, 0, 0}}};
    zfac_vertex v = {{0, 0, 0}, {0, 0, 1}};
    if (!zfac_apply(&p, &m, 1, &v, &v, 1))
        return 1;
    printf("AA %.3f  cheek %.3f  head %.2f  eyes %.2f\n",
           speech.w[ZFAC_AA], v.position.y, gaze.head_yaw, gaze.eye_yaw);
    return 0;
}
