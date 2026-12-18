// Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
#include <zvolumetricgpu/zvolumetricgpu.h>
#include <assert.h>
#include <math.h>
#include <string.h>

static const zvg_scene base = {
    .grid={1,1,4,1,16,1,1}, .albedo=.75f, .ambient={1,2,3},
    .view_to_previous={{1,0,0,0, 0,1,0,0, 0,0,1,0, 0,0,0,1}}
};

static void transport(void)
{
    zvg_scene s = base;
    zvg_vec h[4];
    zvg_sample f[4];
    assert(zvg_render(&s,NULL,h,f,4));
    for (int i = 0; i < 4; ++i) {
        assert(f[i].transmission == 1 && f[i].rgb.z == 0);
        assert(zvg_depth(s.grid,i+1) == (float)(2<<i));
    }
    s.extinction = .2f;
    assert(zvg_render(&s,NULL,h,f,4));
    for (int i = 0; i < 4; ++i) {
        double t = exp(-.2*((2<<i)-1));
        assert(fabs(f[i].transmission-t) < 1e-6);
        assert(fabs(f[i].rgb.z-2.25*(1-t)) < 1e-6);
    }
    s.grid = (zvg_grid){2,1,1,1,2,1,1};
    assert(zvg_render(&s,NULL,h,f,4));
    assert(fabs(f[1].transmission-exp(-.2*sqrt(1.25))) < 1e-6);
}

static void headlights(void)
{
    zvg_light l = {.position={0,0,20}, .intensity={100,80,50},
                   .direction={0,0,-1}, .cutoff=.95f};
    zvg_scene s = base;
    s.lights = &l;
    s.light_count = 1;
    s.ambient = (zvg_vec){0};
    s.extinction = .1f;
    s.anisotropy = .7f;
    zvg_vec h[4];
    zvg_sample f[4];
    assert(zvg_phase(1,.7f) > 100*zvg_phase(-1,.7f));
    assert(zvg_render(&s,NULL,h,f,4));
    float lit = f[3].rgb.x;
    assert(lit > 0);
    s.anisotropy = -.7f;
    assert(zvg_render(&s,NULL,h,f,4) && f[3].rgb.x < lit*.01f);
    s.anisotropy = .7f;
    float blade[] = {1,.25f};
    l.shadow = (zvg_shadow){blade,2,1,
        {{0,0,0,0, 0,0,0,0, 0,0,.0625f,0, .75f,.5f,0,1}},0};
    assert(zvg_render(&s,NULL,h,f,4));
    assert(h[1].x > 0 && h[2].x == 0 && h[3].x == 0);
    assert(f[3].rgb.x == f[1].rgb.x && f[3].rgb.x < lit);
    l.shadow.depth = NULL;
    l.flash_hz = 2;
    s.seconds = .25f;
    assert(zvg_render(&s,NULL,h,f,4) && f[3].rgb.x < 1e-6f);
    s.seconds = 0;
    s.frame++;
    assert(zvg_render(&s,NULL,h,f,4) && fabsf(f[3].rgb.x-lit) > 1e-5f);
    l.direction.z = 1;
    assert(zvg_render(&s,NULL,h,f,4) && f[3].rgb.x == 0);
}

static void temporal(void)
{
    zvg_scene s = base;
    s.history_weight = .5f;
    zvg_vec h[2][4] = {0};
    zvg_sample f[4];
    for (unsigned i = 0; i < 12; ++i) {
        assert(zvg_render(&s,h[i%2],h[1-i%2],f,4));
        assert(h[1-i%2][3].x == 1-ldexpf(1,-(int)i-1));
    }
    s.grid = (zvg_grid){2,1,1,1,2,1,1};
    s.view_to_previous.m[12] = 1.5f;
    h[0][1].x = 7;
    assert(zvg_render(&s,h[0],h[1],f,4));
    assert(h[1][0].x == 4 && h[1][1].x == 1);
    assert(!zvg_render(&s,h[0],h[1],f,1));
    assert(!zvg_render(&s,NULL,h[1],f,4));
    assert(!zvg_render(&s,h[0],h[0],f,4));
    s.grid.near_z = 0;
    assert(!zvg_count(s.grid));
}

int main(void)
{
    transport();
    headlights();
    temporal();
    assert(strstr(zvg_compute_450,"#version 450 core") == zvg_compute_450);
    assert(strstr(zvg_fragment_330,"#version 330 core") == zvg_fragment_330);
}
