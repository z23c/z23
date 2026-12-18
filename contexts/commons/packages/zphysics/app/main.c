/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zphysics/zphysics.h"
#include <inttypes.h>
#include <math.h>
#include <stdio.h>

static uint64_t mix(uint64_t hash, double value)
{
    return (hash ^ (uint64_t)llround(value*1000000)) * UINT64_C(1099511628211);
}

static uint64_t vector_hash(uint64_t hash, zphysics_vec3 v)
{
    return mix(mix(mix(hash,v.x),v.y),v.z);
}

#include <time.h>

static bool benchmark(void)
{
    enum { n = 1000, steps = 500 };
    struct zphys_bounds boxes[n];
    struct zphys_pair pairs[n];
    uint32_t order[n], seed = 493;
    struct zphys_broadphase bp = {boxes,order,n,pairs,n,0,0};
    for (int i = 0; i < n; ++i)
        for (int k = 0; k < 3; ++k) {
            seed = seed*1664525u+1013904223u;
            boxes[i].min[k] = seed*(50.0/4294967296.0);
            boxes[i].max[k] = boxes[i].min[k]+1;
        }
    clock_t start = clock();
    size_t checks = 0, hits = 0;
    for (int i = 0; i < steps; ++i) {
        boxes[i].min[0] += 0.1;
        boxes[i].max[0] += 0.1;
        if (!zphys_sweep(&bp,n))
            return false;
        checks += bp.checks;
        hits += bp.count;
    }
    double ms = (clock()-start)*1000.0/CLOCKS_PER_SEC/steps;
    printf("bodies=%d sweeps=%d checks=%.1f pairs=%.1f %.4f ms/step\n",
           n,steps,(double)checks/steps,(double)hits/steps,ms);
    return true;
}

int main(void)
{
    enum { count = 10, frames = 1200 };
    zphysics_body bodies[count] = {
        {.shape=ZPHYSICS_AABB, .position={0,-0.5,0}, .half_extents={12,0.5,4},
         .friction=0.6, .restitution=0.9}
    };
    for (int i = 1; i <= 5; ++i)
        bodies[i] = (zphysics_body){
            .motion=ZPHYSICS_DYNAMIC, .inv_mass=1, .shape=ZPHYSICS_AABB,
            .position={0,i-0.5,0}, .half_extents={0.5,0.5,0.5}, .friction=0.5
        };
    for (int i = 6; i < count; ++i)
        bodies[i] = (zphysics_body){
            .motion=ZPHYSICS_DYNAMIC, .inv_mass=1, .radius=0.45,
            .position={2*(i-5),i,0}, .restitution=0.85
        };
    bodies[8].motion = ZPHYSICS_STATIC;
    zphysics_constraint link = {8,9,2.25};
    zphysics_settings s = {.dt=1.0/120, .gravity={0,-9.81,0}, .damping=0.02,
                            .baumgarte=0.3, .iterations=10};
    uint64_t hash = UINT64_C(14695981039346656037);
    for (int frame = 0; frame < frames; ++frame) {
        zphysics_step(bodies,count,&link,1,s);
        zphysics_hit hit;
        zphysics_vec3 start = {frame%9,12,0};
        if (!zphysics_raycast(bodies,count,start,(zphysics_vec3){0,-1,0},20,&hit))
            return 1;
        hash = mix(mix(hash,hit.index),hit.distance);
        for (int i = 1; i < count; ++i) {
            hash = vector_hash(hash,bodies[i].position);
            hash = vector_hash(hash,bodies[i].velocity);
        }
    }
    printf("steps=%d bodies=%d raycasts=%d digest=%016" PRIx64 "\n",
           frames,count,frames,hash);
    return benchmark() ? 0 : 1;
}
