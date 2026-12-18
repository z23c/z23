// Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
#include <zvolumetricgpu/zvolumetricgpu.h>
#include <stdio.h>
#include <math.h>
#include <time.h>

enum { W = 80, H = 45, D = 64, N = W*H*D, FRAMES = 24 };
static zvg_vec history[2][N];
static zvg_sample faces[N];

int main(void)
{
    static const float blade[] = {1,0.15f,0.15f,1};
    const zvg_shadow shadow = {blade,4,1,
        {{.12f,0,0,0, 0,0,0,0, 0,0,.05f,0, .5f,.5f,0,1}},.001f};
    const zvg_light lights[] = {
        {.position={-1,-.5f,2}, .intensity={400,360,300}, .direction={0,0,1},
         .cutoff=.93f, .shadow=shadow},
        {.position={1,-.5f,2}, .intensity={400,360,300}, .direction={0,0,1},
         .cutoff=.93f, .shadow=shadow},
        {.position={0,1.5f,2}, .intensity={90,35,1}, .cutoff=-1, .flash_hz=2},
        {.position={-5,5,15}, .intensity={240,210,160}, .cutoff=-1},
        {.position={5,5,36}, .intensity={240,210,160}, .cutoff=-1},
        {.position={7,1,19}, .intensity={180,80,24}, .cutoff=-1}
    };
    zvg_scene s = {.grid={W,H,D,.25f,96,1,.5625f}, .extinction=.047f,
        .albedo=.92f, .anisotropy=.62f, .ambient={.07f,.12f,.24f}, .snow=.65f,
        .lights=lights, .light_count=sizeof lights/sizeof *lights,
        .view_to_previous={{1,0,0,0, 0,1,0,0, 0,0,1,0, 0,0,0,1}}};
    double total = 0;
    clock_t start = clock();
    for (unsigned i = 0; i < FRAMES; ++i) {
        s.frame = i;
        s.seconds = i/60.f;
        s.history_weight = i ? .8f : 0;
        if (!zvg_render(&s,history[1-i%2],history[i%2],faces,N)) {
            fputs("Cedar Street render failed\n",stderr);
            return 1;
        }
        for (size_t j = N-W*H; j < N; ++j)
            total += faces[j].rgb.x + faces[j].rgb.y + faces[j].rgb.z;
    }
    clock_t end = clock();
    if (start == (clock_t)-1 || end <= start) return 1;
    double ms = 1000.0*(end-start)/CLOCKS_PER_SEC;
    printf("Cedar Street winter blue hour | %dx%dx%d | %d frames | CPU %.3f ms"
           " | %.3f ms/frame | mean RGB sum %.8f\n",W,H,D,FRAMES,ms,
           ms/FRAMES,total/(W*H*FRAMES));
    return fabs(total/(W*H*FRAMES)-1.46077622) < 1e-4 ? 0 : 1;
}
