/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include <inttypes.h>
#include <math.h>
#include <stdio.h>

#include "zragdoll/zragdoll.h"

static double dist(struct zrg_vec3 a, struct zrg_vec3 b)
{
    double x = b.x - a.x, y = b.y - a.y, z = b.z - a.z;
    return sqrt(x * x + y * y + z * z);
}

static int collapse(void)
{
    static const struct zrg_aabb crate = {{0.4, 0, -0.5}, {1.2, 0.4, 0.5}};
    struct zrg_ragdoll r;
    if (!zrg_init(&r, 0, 0, 0))
        return 1;
    r.boxes = &crate;
    r.box_count = 1;
    zrg_blast(&r, (struct zrg_vec3){-0.6, 0.8, -0.3}, 2.0, 60);
    for (int i = 0; i < 180; ++i)
        if (!zrg_step(&r, 1.0 / 60))
            return 1;
    double worst = 0;
    for (int i = 0; i < ZRG_BONE_COUNT; ++i) {
        double len = dist(r.pos[zrg_bones[i].parent], r.pos[zrg_bones[i].child]);
        double error = fabs(len - r.bone_len[i]);
        worst = fmax(worst, error);
        printf("bone %2d length %.4f m, error %.6f m\n", i, len, error);
    }
    printf("collapse: head y %.3f m, worst joint error %.6f m, digest %016" PRIx64
           "\n", r.pos[ZRG_HEAD].y, worst, zrg_digest(&r));
    return 0;
}

static int stair_plant(void)
{
    for (int step = 0; step < 3; ++step) {
        struct zrg_vec3 hip = {0.1, 0.92 + 0.17 * step, 0.28 * step};
        struct zrg_vec3 ankle = {0.1, 0.08 + 0.17 * (step + 1),
                                 0.28 * (step + 1)};
        struct zrg_vec3 pole = {0.1, hip.y - 0.4, hip.z + 1}, knee, end;
        if (!zrg_ik_two_bone(hip, ankle, pole, 0.42, 0.42, &knee, &end))
            return 1;
        printf("stair %d: knee (%.3f %.3f %.3f), foot error %.6f m\n", step + 1,
               knee.x, knee.y, knee.z, dist(end, ankle));
    }
    return 0;
}

static int reach(void)
{
    struct zrg_vec3 joints[7];
    double lengths[6], error;
    for (int i = 0; i < 7; ++i)
        joints[i] = (struct zrg_vec3){0, 0.25 * i, 0};
    for (int i = 0; i < 6; ++i)
        lengths[i] = 0.25;
    const struct zrg_chain chain = {joints, lengths, 6, 0.9};
    if (!zrg_ik_fabrik(&chain, (struct zrg_vec3){0.7, 0.8, 0.3}, 64, 1e-5,
                       &error))
        return 1;
    printf("fabrik 6 bones: tip error %.6f m\n", error);
    return 0;
}

int main(void)
{
    return collapse() || stair_plant() || reach();
}
