/* SPDX-License-Identifier: Apache-2.0 */
#include <zlightmap/zlightmap.h>
#include <assert.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
typedef zlm_vec vec;
static zlm_triangle mesh[12];
static const zlm_scene scene = {mesh, 12};
static zlm_sum full[1024], combined[1024], part[256];
static zlm_pixel a[1024], b[1024];
static zlm_tile square(uint32_t n) { return (zlm_tile){n, n, 0, 0, n, n}; }
static void wall(int id, int p, int q, int r, int s, vec normal, vec albedo, vec emission)
{
    int order[] = {p, q, r, p, r, s};
    for (int j = 0; j < 6; j++) {
        int k = order[j];
        vec pos = {k & 1, (k >> 1) & 1, k >> 2};
        zlm_triangle *t = mesh + id * 2 + j / 3;
        t->vertex[j % 3] = (zlm_vertex){pos, normal, id ? 0 : pos.x, id ? 0 : pos.y};
        t->albedo = albedo;
        t->emission = emission;
    }
}
static void box(bool uniform)
{
    vec white = {1, 1, 1}, gray = {.5, .5, .5}, dark = {0};
    vec paint = uniform ? gray : (vec){.8, .8, .8};
    vec light = uniform ? white : dark;
    wall(0, 0, 1, 3, 2, (vec){0, 0, 1}, paint, light);
    wall(1, 4, 6, 7, 5, (vec){0, 0, -1}, paint, white);
    wall(2, 0, 2, 6, 4, (vec){1, 0, 0}, uniform ? gray : (vec){.9, .03, .03}, light);
    wall(3, 1, 5, 7, 3, (vec){-1, 0, 0}, uniform ? gray : (vec){.03, .9, .03}, light);
    wall(4, 0, 4, 5, 1, (vec){0, 1, 0}, paint, light);
    wall(5, 2, 3, 7, 6, (vec){0, -1, 0}, paint, light);
}
static void furnace(void)
{
    box(true);
    zlm_buffer out = {square(4), full, 1024};
    assert(zlm_bake(scene, (zlm_job){17, 0, 32768, 18}, out));
    assert(zlm_resolve(out, a, 1024));
    double worst = 0;
    for (int i = 0; i < 16; i++) {
        vec v = a[i].rgb;
        assert(a[i].valid && v.x == v.y && v.x == v.z);
        worst = fmax(worst, fabs(v.x / 2 - 1));
    }
    printf("furnace max relative error %.6f\n", worst);
    assert(worst < .02);
}
static void bleeding(void)
{
    box(false);
    zlm_tile strip = {8, 8, 0, 4, 8, 5};
    zlm_buffer out = {strip, full, 1024};
    assert(zlm_bake(scene, (zlm_job){99, 0, 8192, 0}, out));
    assert(zlm_resolve(out, b, 1024));
    assert(zlm_bake(scene, (zlm_job){99, 0, 8192, 6}, out));
    assert(zlm_resolve(out, a, 1024));
    assert(a[0].rgb.x > a[0].rgb.y && a[7].rgb.y > a[7].rgb.x);
    for (int i = 0; i < 8; i++) {
        assert(a[i].rgb.x > b[i].rgb.x && a[i].rgb.y > b[i].rgb.y && a[i].rgb.z > b[i].rgb.z);
    }
    printf("floor left R/G %.4f %.4f, right R/G %.4f %.4f\n", a[0].rgb.x, a[0].rgb.y, a[7].rgb.x,
           a[7].rgb.y);
}
static void tiled(void)
{
    box(false);
    zlm_buffer ref = {square(32), full, 1024}, dst = {square(32), combined, 1024};
    assert(zlm_bake(scene, (zlm_job){42, 0, 64, 4}, ref));
    for (uint32_t y = 0; y < 32; y += 16)
        for (uint32_t x = 0; x < 32; x += 16)
            for (uint32_t j = 0; j < 64; j += 32) {
                zlm_buffer sub = {{32, 32, x, y, x + 16, y + 16}, part, 256};
                assert(zlm_bake(scene, (zlm_job){42, j, j + 32, 4}, sub));
                assert(zlm_merge(dst, sub));
            }
    assert(zlm_digest(ref) == zlm_digest(dst));
    assert(zlm_digest(dst) == UINT64_C(0x9c17ce7c77b1682d));
    assert(zlm_resolve(ref, a, 1024) && zlm_resolve(dst, b, 1024));
    for (int i = 0; i < 1024; i++) {
        assert(full[i].sample_count == 64 && combined[i].sample_count == 64);
        for (int k = 0; k < 3; k++)
            assert(full[i].rgb[k] == combined[i].rgb[k]);
        assert(a[i].rgb.x == b[i].rgb.x && a[i].rgb.y == b[i].rgb.y && a[i].rgb.z == b[i].rgb.z);
    }
    printf("merged digest %016" PRIx64 "\n", zlm_digest(dst));
}
static void coverage(void)
{
    box(true);
    zlm_texel g[4];
    assert(zlm_rasterize(scene, square(2), g, 4));
    assert(g[1].coverage && g[1].pos.x == .75 && g[1].pos.y == .25 && g[1].normal.z == 1);
    mesh[0].vertex[0].normal = (vec){1, 0, 1e-300};
    mesh[0].vertex[2].normal = (vec){-1, 0, 1e-300};
    assert(zlm_rasterize(scene, square(1), g, 1) && g[0].normal.z == 1);
    mesh[0].vertex[1].u = .01;
    mesh[0].vertex[2].u = .01;
    assert(zlm_rasterize((zlm_scene){mesh, 1}, square(2), g, 4));
    assert(g[0].coverage && g[2].coverage && !g[1].coverage && !g[3].coverage);
    zlm_pixel p[25] = {0};
    p[0] = (zlm_pixel){{3, 2, 1}, 1};
    assert(zlm_dilate_gutters(square(5), p, 25, 2));
    for (int i = 0; i < 25; i++) {
        bool filled = i % 5 <= 2 && i / 5 <= 2;
        assert(p[i].valid == filled);
        if (filled)
            assert(p[i].rgb.x == 3 && p[i].rgb.y == 2 && p[i].rgb.z == 1);
    }
}
static void invalid(void)
{
    box(true);
    zlm_buffer out = {square(2), full, 4}, src = {square(2), part, 4};
    zlm_job job = {0, 0, 1, 2};
    assert(!zlm_bake(scene, job, (zlm_buffer){square(0), full, 4}));
    assert(!zlm_bake(scene, job, (zlm_buffer){square(2), (void *)mesh, 4}));
    assert(!zlm_resolve(out, (void *)full, 4));
    assert(!zlm_merge(out, out));
    mesh[0].vertex[0].pos.x = NAN;
    assert(!zlm_bake(scene, job, out));
    mesh[0].vertex[0].pos.x = INFINITY;
    assert(!zlm_bake(scene, job, out));
    box(true);
    mesh[0].albedo.y = 1.01;
    assert(!zlm_bake(scene, job, out));
    src.tile.width++;
    assert(!zlm_merge(out, src));
    src.tile.width--;
    src.tile.x1 = 3;
    assert(!zlm_merge(out, src));
    src.tile.x1 = 2;
    for (int i = 0; i < 4; i++) {
        full[i] = (zlm_sum){{1, 1, 1}, 1};
        part[i] = full[i];
    }
    full[3].sample_count = UINT32_MAX;
    uint64_t before = zlm_digest(out);
    assert(!zlm_merge(out, src) && before == zlm_digest(out));
    full[3].sample_count = 1;
    full[3].rgb[0] = UINT64_MAX;
    assert(!zlm_merge(out, src));
}

static void transfer_test(void)
{
    box(true);
    zlm_scene panel = {mesh + 4, 2};
    vec p = {.05, .5, .5}, n = {-1, 0, 0};
    zlm_probe job = {4096, 17, 2, 2, .001};
    zlm_transfer front, back;
    assert(zlm_hemisphere(panel, p, n, job, &front));
    assert(front.visibility[0] > 0 && front.visibility[0] < .2);
    assert(front.visibility[1] == 1 && front.clearance[1] == 1);
    assert(front.clearance[0] > front.visibility[0] && front.clearance[0] < 1);
    assert(front.access >= 0 && front.access < .05);
    assert(front.bounce.x > .2 && front.bounce.x < .3);
    assert(front.access + front.bounce.z <= 1);
    assert(zlm_hemisphere(panel, p, (vec){1, 0, 0}, job, &back));
    assert(fabs(front.visibility[0] - back.visibility[1]) < .001);
    assert(back.visibility[0] == 1 && back.bounce.x == 0);
    job.hops = 0;
    assert(zlm_hemisphere(panel, p, n, job, &back));
    assert(back.bounce.x == 0 && back.visibility[0] == front.visibility[0]);
    job.samples = 0;
    assert(!zlm_hemisphere(panel, p, n, job, &back));
}

static void contact_test(void)
{
    enum { N = 128, COUNT = N*N };
    static zlm_contact work[COUNT];
    static uint8_t rgba[4*COUNT], again[4*COUNT];
    box(true);
    zlm_scene base = {mesh + 8, 2};
    for (int i = 8; i < 10; ++i)
        for (int j = 0; j < 3; ++j)
            mesh[i].vertex[j].pos.y = .03;
    zlm_plate plate = {-1, -1, 3, 3, 0, N, 64};
    assert(!zlm_contact_bake(base, plate, work, COUNT-1, rgba, COUNT));
    assert(!zlm_contact_bake(base, plate, work, COUNT, rgba, COUNT-1));
    clock_t begin = clock();
    assert(zlm_contact_bake(base, plate, work, COUNT, rgba, COUNT));
    double ms = 1000.0 * (clock() - begin) / CLOCKS_PER_SEC;
    printf("contact 128x128, 64 spp, two triangles %.3f ms CPU\n", ms);
    assert(zlm_contact_bake(base, plate, work, COUNT, again, COUNT));
    assert(!memcmp(rgba, again, sizeof rgba));
    int mid = (N/2)*N;
    assert(rgba[4*(mid+64)] > 150 && rgba[4*(mid+64)+1] > 220);
    assert(rgba[4*(mid+10)] < 4 && rgba[4*(mid+10)+1] < 8);
    assert(rgba[4*(mid+42)+2] < 128 && rgba[4*(mid+85)+2] > 128);
    for (int i = 0; i < COUNT; ++i) {
        assert(work[i].pencil >= 0 && work[i].pencil <= work[i].halo && work[i].halo <= 1);
        int mirror = i/N*N + N-1-i%N;
        assert(abs(rgba[4*i] - rgba[4*mirror]) <= 20);
    }
}
int main(void)
{
    transfer_test();
    contact_test();
    furnace();
    bleeding();
    tiled();
    coverage();
    invalid();
    return 0;
}
