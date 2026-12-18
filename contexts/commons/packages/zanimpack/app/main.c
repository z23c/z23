/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zanimpack/zanimpack.h"

#include <stdio.h>
#include <string.h>

int main(void)
{
    zanimpack_quat q = {0, 0, 0, 1};
    zanimpack_sample s;
    zanimpack_track_in tr;
    zanimpack_clip_in clip;
    uint8_t packed[6];
    uint8_t buf[128];
    size_t n = 0;
    size_t i;
    unsigned h = 0;
    if (zanimpack_quat_pack(&q, packed) != ZANIMPACK_OK) return 1;
    memset(&s, 0, sizeof s);
    s.q.w = 1.0;
    s.v.x = 1.0;
    memset(&tr, 0, sizeof tr);
    tr.channel = ZANIMPACK_CH_POS;
    tr.key_count = 1;
    tr.keys = &s;
    clip.track_count = 1;
    clip.duration_us = 0;
    clip.tracks = &tr;
    if (zanimpack_encode(&clip, buf, sizeof buf, &n) != ZANIMPACK_OK) return 1;
    for (i = 0; i < 6; i++) h = h * 131u + packed[i];
    for (i = 0; i < n; i++) h = h * 131u + buf[i];
    printf("%u\n", h);
    return 0;
}
