/* SPDX-License-Identifier: Apache-2.0 */
#include "zworldrt/zworldrt.h"
#include <assert.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

enum { N = 10000, BLOCKS = 3 * ((N + 63) / 64) };
static zwrt_block storage[BLOCKS];
static zwrt_instance out[N];
static zwrt_edit scene[N];
static zwrt_world w;

static zwrt_edit spawn(zwrt_kind kind, double x, double y, double z)
{
    return (zwrt_edit){.action = ZWRT_SPAWN, .value = {
        .kind = kind, .world_pos = {x,y,z}, .quat = {0,0,0,1},
        .bounds_radius = 0.5, .asset_rev = 1, .active_flags = 1}};
}

static zwrt_frame start(uint32_t n)
{
    assert(zwrt_init(&w, storage, BLOCKS, n, 5, n));
    return (zwrt_frame){.camera = {{0}, 1, 500, 1, 1},
        .out = out, .capacity = n, .edits = scene, .edit_count = n};
}

static void author(void)
{
    for (int i = 0; i < N; i++) {
        int j = i % 2500;
        int x = j % 50 - 25, z = j / 50;
        switch (i / 2500) {
        case 0: /* House rooms, lamps and doors */
            scene[i] = spawn(j % 11 ? ZWRT_LIGHT : ZWRT_PORTAL, x*3, j%4, z*3+5);
            break;
        case 1: /* Bowling lanes */
            scene[i] = spawn(j % 10 ? ZWRT_PROP : ZWRT_AVATAR, x*2, 0, z-20);
            scene[i].value.vel[2] = 2.5;
            break;
        case 2: /* City grid */
            scene[i] = spawn(ZWRT_VEHICLE, x*20, 0, z*15);
            scene[i].value.vel[0] = 7.25;
            break;
        default: /* Airport approaches */
            scene[i] = spawn(ZWRT_AIRCRAFT, x*8, 80, z*10);
            scene[i].value.vel[2] = -12;
        }
    }
}

static void ordered(uint32_t n)
{
    for (uint32_t i = 1; i < n; i++) {
        const zwrt_instance *a = out + i - 1, *b = out + i;
        assert(a->kind <= b->kind);
        if (a->kind != b->kind)
            continue;
        assert(a->dist_bucket <= b->dist_bucket);
        if (a->dist_bucket == b->dist_bucket)
            assert(a->handle.idx < b->handle.idx);
    }
}

static void animate(void *ctx, uint64_t tick, zwrt_handle h, zwrt_entity *e)
{
    (void)ctx;
    e->asset_rev += (tick + h.idx) % 3;
}

static uint64_t stress(unsigned hz)
{
    zwrt_frame f = start(N);
    assert(zwrt_run(&w, &f) && w.live.count == N);
    f.edit_count = 0;
    f.hooks.animate = animate;
    uint64_t prev = 0;
    for (unsigned i = 1; i <= hz; i++) {
        uint64_t now = UINT64_C(1000000000) * i / hz;
        f.elapsed_ns = now - prev;
        prev = now;
        assert(zwrt_run(&w, &f));
    }
    assert(w.live.tick == 120 && !w.live.remainder);
    assert(f.visible > 0 && f.visible < N && f.lights > 0);
    ordered(f.visible);
    zwrt_entity e;
    zwrt_handle h;
    assert(zwrt_handle_at(&w, 2501, &h) && zwrt_get(&w, h, &e));
    assert(fabs(e.world_pos[2] + 17.5) < 1e-10 && e.asset_rev == 121);
    printf("%u Hz  ticks=120  visible=%u  digest=%016" PRIx64 "\n",
           hz, f.visible, zwrt_digest(&w));
    return zwrt_digest(&w);
}

static void camera(void)
{
    zwrt_frame f = start(1);
    f.camera = (zwrt_camera){{6371000.123456, 49.7, -3100004.56789},1,100,1,1};
    scene[0] = spawn(ZWRT_PROP,6371000,50,-3100000);
    assert(zwrt_run(&w, &f) && f.visible == 1);
    for (int k = 0; k < 3; k++)
        assert(fabs(out[0].p_rel[k] -
                    (scene[0].value.world_pos[k] - f.camera.pos[k])) < 1e-6);
    f = start(5);
    f.camera.far_z = 100;
    zwrt_edit ops[] = {spawn(ZWRT_PROP,0,0,100), spawn(ZWRT_PROP,0,0,1),
        spawn(ZWRT_PROP,3.6,0,3), spawn(ZWRT_PROP,3.8,0,3), spawn(ZWRT_PROP,0,0,-1)};
    f.edits = ops;
    assert(zwrt_run(&w, &f) && f.visible == 3);
    assert(out[0].reversed_z == 1 && out[2].reversed_z == 0);
    assert(out[1].handle.idx == 2 && out[1].reversed_z > 0);
    assert(!zwrt_extract(&w, &f.camera, out, 4, &f.visible));
    assert(zwrt_extract(&w, &f.camera, out, 5, &f.visible) && f.visible == 3);
}

static void rejected(zwrt_frame *f)
{
    uint64_t before = zwrt_digest(&w);
    zwrt_block copy;
    memcpy(&copy, w.live.blocks, sizeof(copy));
    uint32_t issued = w.issued;
    assert(!zwrt_run(&w, f));
    assert(before == zwrt_digest(&w) && issued == w.issued);
    assert(!memcmp(&copy, w.live.blocks, sizeof(copy)));
}

static void transactions(void)
{
    zwrt_frame f = start(4);
    zwrt_edit ops[4] = {spawn(ZWRT_AVATAR,0,0,3), spawn(ZWRT_PROP,0,0,5)};
    f.edits = ops;
    f.edit_count = 2;
    assert(zwrt_run(&w, &f));
    uint64_t initial = zwrt_digest(&w);
    zwrt_handle a, b, c;
    assert(zwrt_handle_at(&w,0,&a) && zwrt_handle_at(&w,1,&b));
    ops[0] = (zwrt_edit){.action = ZWRT_MOVE, .target = a, .value.world_pos = {1,2,3}};
    ops[1] = (zwrt_edit){.action = ZWRT_SET_ASSET_REV, .target = a, .value.asset_rev = 7};
    ops[2] = (zwrt_edit){.action = ZWRT_DESTROY, .target = b};
    ops[3] = spawn(ZWRT_LIGHT,1,1,2);
    f.edit_count = 4;
    assert(zwrt_run(&w, &f) && zwrt_digest(&w) != initial);
    zwrt_entity e;
    assert(zwrt_get(&w,a,&e) && e.asset_rev == 7 && e.world_pos[1] == 2);
    assert(!zwrt_get(&w,b,&e) && zwrt_handle_at(&w,1,&c) && b.gen != c.gen);
    ops[0].value.world_pos[0] = 42;
    f.edit_count = 3;
    rejected(&f);
    ops[2] = ops[0];
    ops[2].value.world_pos[2] = NAN;
    rejected(&f);
    f.edit_count = 5;
    rejected(&f);
    f.edit_count = 4;
    for (int i = 0; i < 4; i++)
        ops[i] = ops[3];
    rejected(&f);
    f.edit_count = 0;
    f.elapsed_ns = 10000000;
    assert(zwrt_run(&w,&f) && w.live.tick == 1);
    assert(zwrt_undo_last_tx(&w) && zwrt_digest(&w) == initial && !w.live.remainder);
    assert(!zwrt_undo_last_tx(&w) && !zwrt_get(&w,c,&e) && zwrt_get(&w,b,&e));
    ops[0] = (zwrt_edit){.action = ZWRT_DESTROY, .target = b};
    f.edit_count = 2;
    assert(zwrt_run(&w,&f) && !zwrt_get(&w,c,&e));
}

static unsigned phases, calls[4];
static zwrt_handle escaped;

static void observe(void *ctx, zwrt_phase phase, uint64_t tick)
{
    (void)ctx;
    assert((unsigned)phase == phases++);
    assert(tick == (phase >= ZWRT_PHYSICS_FIXED_STEP));
    assert(!zwrt_undo_last_tx(&w));
}

static void drive(void *ctx, uint64_t tick, zwrt_handle h, zwrt_entity *e)
{
    (void)ctx;
    assert(tick == 1 && h.idx == (unsigned)e->kind && h.idx < 4);
    calls[h.idx]++;
    e->vel[0] = 120;
}

static void invalid(void *ctx, uint64_t tick, zwrt_handle h, zwrt_entity *e)
{
    (void)ctx;
    (void)tick;
    escaped = h;
    e->vel[1] = INFINITY;
}

static void dispatch(void)
{
    zwrt_frame f = start(6);
    for (int i = 0; i < 6; i++)
        scene[i] = spawn((zwrt_kind)i,0,0,5);
    f.elapsed_ns = 8333334;
    f.hooks.avatar = invalid;
    assert(!zwrt_run(&w,&f) && !w.live.count);
    f.hooks = (zwrt_hooks){observe,drive,drive,drive,drive,NULL,NULL};
    assert(zwrt_run(&w,&f) && phases == 8 && f.steps == 1);
    zwrt_entity e;
    assert(!zwrt_get(&w,escaped,&e));
    for (int i = 0; i < 4; i++)
        assert(calls[i] == 1 && out[i].p_rel[0] == 1);
    f.edit_count = 0;
    f.hooks = (zwrt_hooks){0};
    f.elapsed_ns = UINT64_MAX;
    assert(zwrt_run(&w,&f) && f.steps == 5 && w.live.tick == 6);
    f.camera.near_z = NAN;
    rejected(&f);
}

static void validation(void)
{
    assert(!zwrt_init(&w,storage,2,1,1,1));
    zwrt_frame f = start(1);
    f.edits = NULL;
    rejected(&f);
    zwrt_edit op = spawn(ZWRT_PROP,0,0,3);
    f.edits = &op;
    op.value.quat[3] = 0;
    rejected(&f);
    op.value.quat[3] = 1;
    f.capacity = 0;
    rejected(&f);
    assert(!zwrt_profile_budget((zwrt_profile)-1));
    for (int i = 0; i < 3; i++) {
        const zwrt_budget *b = zwrt_profile_budget(i);
        assert(zwrt_qualifies(i,b->frame_ns,b->draws,b->vram_mib));
        assert(!zwrt_qualifies(i,b->frame_ns+1,1,1));
        assert(!zwrt_qualifies(i,1,b->draws+1,1));
        assert(!zwrt_qualifies(i,1,1,b->vram_mib+1));
        assert(!zwrt_qualifies(i,0,1,1));
    }
}

int main(void)
{
    validation();
    dispatch();
    transactions();
    camera();
    author();
    uint64_t expected = stress(60);
    assert(expected == stress(120));
    assert(expected == stress(30));
    puts("zworldrt passed");
    return 0;
}
