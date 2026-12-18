// SPDX-License-Identifier: Apache-2.0
#ifndef ZBIL_INTERNAL_H
#define ZBIL_INTERNAL_H
#include <math.h>
#include <zbilliards/zbilliards.h>
typedef struct zbil_world World;
typedef struct zbil_ball Ball;
typedef struct zbil_table_cfg Table;
typedef struct zbil_shot_report Report;
static inline double dot(const double *a, const double *b) {
    return a[0] * b[0] + a[1] * b[1] + a[2] * b[2];
}
static inline void cross(double *c, const double *a, const double *b) {
    for (int i = 0; i < 3; i++) {
        int j = (i + 1) % 3, k = (i + 2) % 3;
        c[i] = a[j] * b[k] - a[k] * b[j];
    }
}
void zbil_contacts(World *w);
void zbil_respot(World *w, int id);
#endif
