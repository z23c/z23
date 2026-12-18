/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#ifndef ZGTAO_CEDAR_H
#define ZGTAO_CEDAR_H
#include "zgtao/zgtao.h"
enum { WIDTH = 96, HEIGHT = 64, COUNT = WIDTH * HEIGHT };
/* Synthetic Cedar Street depth capture in metres, looking down at
 * pavement, a raised curb and a chassis with two projecting tires. */
static zgtao_view cedar(float *depth)
{
    for (int y = 0; y < HEIGHT; y++)
        for (int x = 0; x < WIDTH; x++) {
            float z = x < 20 ? 3.85f : 4;
            if (x >= 28 && x < 70 && y >= 12 && y < 52)
                z = 3.55f;
            if (x >= 25 && x < 31 && ((y >= 15 && y < 22) || (y >= 42 && y < 49)))
                z = 3.7f;
            depth[y * WIDTH + x] = z;
        }
    return (zgtao_view){WIDTH, HEIGHT, 100, 1, .6f, depth};
}
#endif
