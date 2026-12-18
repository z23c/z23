/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#undef NDEBUG
#include "../app/scenarios.h"
#include <inttypes.h>
#include <stdio.h>

static void check_aliasing(void)
{
    const zimp_atlas_layout layout = {{HEMI_OCTAHEDRON, GRID}, TILE};
    union { zimp_proxy proxy; zimp_texel texels[TEXELS]; zimp_shaded output; } memory;
    memset(&memory, 0, sizeof memory);
    memory.proxy = fixture_proxy(ZIMP_BUILDING);
    unsigned char saved[sizeof memory];
    memcpy(saved, &memory, sizeof saved);
    assert(zimp_bake_atlas(layout, &memory.proxy, memory.texels, TEXELS) == ZCONTRACT_INVALID_ARG);
    zimp_sample sample = {.view = {1,1,0}, .light = {1,0,0}};
    assert(zimp_sample_shade(layout, memory.texels, TEXELS, &sample,
                             &memory.output) == ZCONTRACT_INVALID_ARG);
    assert(memcmp(saved, &memory, sizeof saved) == 0);
}

static void check_triangle(void)
{
    const zimp_grid grid = {HEMI_OCTAHEDRON, GRID};
    const double points[][2] = {{2.125, 4.25}, {2.875, 4.625}, {7, 1.5}, {7, 7}};
    for (unsigned j = 0; j < sizeof points/sizeof *points; ++j) {
        double x = points[j][0], y = points[j][1];
        zimp_oct oct = {2*x/(GRID-1) - 1, 2*y/(GRID-1) - 1};
        fixture_vec dir;
        zimp_views views;
        assert(zimp_oct_to_dir(grid.mapping, oct, &dir) == ZCONTRACT_OK);
        assert(zimp_select_views(grid, dir, &views) == ZCONTRACT_OK);
        double u = 0, v = 0;
        for (unsigned i = 0; i < 3; ++i) {
            unsigned id = views.frame[i];
            u += views.weight[i]*(id % GRID);
            v += views.weight[i]*(id / GRID);
        }
        assert(fabs(u - x) < 1e-12 && fabs(v - y) < 1e-12);
    }
}

static void check_full_seam(void)
{
    const zimp_atlas_layout layout = {{FULL_OCTAHEDRON, GRID}, TILE};
    zimp_texel atlas[TEXELS];
    zimp_proxy p = fixture_proxy(ZIMP_BUILDING);
    assert(zimp_bake_atlas(layout, &p, atlas, TEXELS) == ZCONTRACT_OK);
    zimp_sample s = {.view = {1,-0.65,1e-8}, .light = {1,1,0}, .point = {0,0.13,0.22}};
    zimp_shaded a, b;
    assert(zimp_sample_shade(layout, atlas, TEXELS, &s, &a) == ZCONTRACT_OK);
    s.view.z = -s.view.z;
    assert(zimp_sample_shade(layout, atlas, TEXELS, &s, &b) == ZCONTRACT_OK);
    assert(a.alpha > 0 && fabs(a.alpha - b.alpha) < 1e-6);
    assert(fabs(a.depth - b.depth) < 1e-6);
    assert(fabs(brightness(a) - brightness(b)) < 1e-6);
}

static void check_transparent_crown(void)
{
    enum { SIDE = 9, COUNT = 3*3*SIDE*SIDE };
    const zimp_atlas_layout layout = {{HEMI_OCTAHEDRON, 3}, SIDE};
    zimp_texel atlas[COUNT];
    zimp_proxy p = fixture_proxy(ZIMP_CONIFER);
    p.surface.base_color[3] = 0;
    assert(zimp_bake_atlas(layout, &p, atlas, COUNT) == ZCONTRACT_OK);
    /* All four subrays in the overhead center pixel cross the crown. */
    zimp_texel center = atlas[4*SIDE*SIDE + 4*SIDE + 4];
    assert(center.alpha == 255 && center.albedo[0] == 77 && center.albedo[1] == 32);
}

int main(void)
{
    uint64_t digest = run_scenarios();
    check_aliasing();
    check_triangle();
    check_full_seam();
    check_transparent_crown();
    assert(digest == UINT64_C(0xe9d6f31e4459f391));
    printf("%016" PRIx64 "\n", digest);
    return 0;
}
