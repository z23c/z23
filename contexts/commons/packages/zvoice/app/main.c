/* SPDX-License-Identifier: Apache-2.0 */
#include "zvoice/zvoice.h"
#include <math.h>
#include <stdio.h>

int main(void)
{
    int16_t pcm[320], stereo[640] = {0};
    uint8_t packet[164], digest[32];
    zvc_vad vad = {0};
    zvc_jitter queue;
    for (int i = 0; i < 320; ++i)
        pcm[i] = (int16_t)(12000 * sin(0.15 * i));
    if (!zvc_gate(&vad, pcm, 320)) return 1;
    size_t bytes = zvc_encode(pcm, 320, packet, sizeof packet);
    if (!zvc_init(&queue, 320) || !zvc_push(&queue, 1, 0, packet, bytes)) return 1;
    for (int i = 0; i < 2; ++i)
        if (zvc_pull(&queue, pcm, 320) != ZVC_WAIT) return 1;
    if (zvc_pull(&queue, pcm, 320) != ZVC_AUDIO ||
        !zvc_spatial_mix(pcm, 320, 1, 0.8, stereo, 640) ||
        !zvc_digest(packet, bytes, digest)) return 1;
    printf("%zu PCM bytes -> %zu packet bytes, stereo (%d, %d), SHA3-256 ",
           sizeof pcm, bytes, stereo[638], stereo[639]);
    for (int i = 0; i < 32; ++i) printf("%02x", digest[i]);
    puts("");
    return 0;
}
