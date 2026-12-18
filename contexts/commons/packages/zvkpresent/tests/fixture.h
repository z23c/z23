/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#ifndef ZVP_FIXTURE_H
#define ZVP_FIXTURE_H
#include "zvkpresent/zvkpresent.h"
#include <inttypes.h>
#include <stdio.h>
#include "frame_mock.h"
#include "present_mock.h"
#include "scene.h"
#include "regression.h"
static void rendered(struct zvp_presenter *p, struct scene *s, uint64_t *digest)
{
    unsigned draws = m.draws, submits = m.submits, presents = m.presents;
    unsigned pipelines = m.pipelines, sets = m.sets, vertices = m.vertices, indices = m.indices;
    unsigned begins = m.begins, ends = m.ends, viewports = m.viewports, scissors = m.scissors;
    unsigned barriers = m.barriers;
    unsigned signals = m.semaphore_signals;
    s->frame.generation = p->generation;
    struct zvp_result result;
    assert(zvp_execute(p, &s->frame, &result) == ZVP_OK);
    assert(result.draws == 1 && result.gpu.ticks == 500);
    assert(result.gpu.us == 1.0 && result.gpu.ms == .001);
    assert(result.digest != 0);
    if (*digest) assert(result.digest == *digest);
    *digest = result.digest;
    assert(m.draws == draws+1 && m.submits == submits+1 && m.presents == presents+1);
    assert(m.semaphore_signals == signals+1);
    assert(m.pipelines == pipelines+1 && m.sets == sets+1);
    assert(m.vertices == vertices+1 && m.indices == indices+1);
    assert(m.begins == begins+1 && m.ends == ends+1 && m.viewports == viewports+1);
    assert(m.scissors == scissors+1);
    assert(m.barriers == barriers+s->plan.barrier_count);
}
static void resize_checks(struct zvp_presenter *p, struct scene *s)
{
    struct zvp_result result;
    uint64_t generation = p->generation;
    unsigned draws = m.draws;
    m.extent = (struct zvp_extent){800,600};
    m.acquire_result = ZVP_OUT_OF_DATE;
    assert(zvp_execute(p,&s->frame,&result) == ZVP_OUTDATED);
    assert(p->generation > generation && p->chain.extent.width == 800);
    assert(m.draws == draws);
    assert(zvp_execute(p,&s->frame,&result) == ZVP_OUTDATED);
    s->frame.generation = p->generation;
    generation = p->generation;
    m.present_result = ZVP_SUBOPTIMAL;
    assert(zvp_execute(p,&s->frame,&result) == ZVP_OUTDATED);
    assert(m.draws == draws+1 && result.draws == 1 && result.digest != 0 && p->generation > generation);
    s->frame.generation = p->generation;
    generation = p->generation;
    m.present_result = ZVP_OUT_OF_DATE;
    assert(zvp_execute(p,&s->frame,&result) == ZVP_OUTDATED);
    assert(m.draws == draws+2 && result.draws == 1 && p->generation > generation);
    s->frame.generation = p->generation;
    generation = p->generation;
    m.acquire_result = ZVP_SUBOPTIMAL;
    assert(zvp_execute(p,&s->frame,&result) == ZVP_OUTDATED);
    assert(m.draws == draws+3 && result.draws == 1 && result.digest != 0 && p->generation > generation);
    m.extent = (struct zvp_extent){1024,768};
    assert(zvp_resize(p,m.extent) == ZVP_OK);
    assert(p->chain.extent.width == 1024 && p->chain.extent.height == 768);
    s->frame.generation = p->generation;
}
static void recovery_checks(struct zvp_presenter *p, struct scene *s,
                            struct zvp_device *device)
{
    struct zvp_result result;
    m.acquire_result = VK_ERROR_DEVICE_LOST;
    assert(zvp_execute(p,&s->frame,&result) == ZVP_DEVICE_LOST);
    assert(p->lost);
    unsigned uploads = m.uploads, releases = m.releases, pipelines = m.pipeline_creates;
    scene_drop(s);
    assert(m.releases == releases+1 && !m.gpu_live && !m.pipeline_live);
    static int replacement;
    device->device = (VkDevice)(void *)&replacement;
    uint64_t generation = p->generation;
    assert(zvp_recover(p,device) == ZVP_OK);
    assert(!p->lost && p->generation > generation && p->image_count == 2);
    assert(p->device.device == device->device && p->chain.extent.width == 1024);
    scene_bind(s,p);
    assert(m.uploads == uploads+1 && m.pipeline_creates == pipelines+1);
    s->frame.generation = p->generation;
    uint64_t digest = 0; rendered(p,s,&digest);
}
static void invalid_chain_checks(struct zvp_presenter *presenter)
{
    assert(zvp_resize(presenter,(struct zvp_extent){0,480}) == ZVP_INVALID);
    assert(zvp_resize(presenter,(struct zvp_extent){640,0}) == ZVP_INVALID);
    assert(zvp_resize(presenter,(struct zvp_extent){UINT32_MAX,480}) == ZVP_INVALID);
    assert(zvp_resize(presenter,(struct zvp_extent){640,UINT32_MAX}) == ZVP_INVALID);
    assert(!presenter->swapchain && !presenter->generation && !m.chains);
    m.zero_images = true;
    assert(zvp_resize(presenter,m.extent) == ZVP_DRIVER_ERROR);
    assert(!presenter->swapchain && !presenter->image_count && !presenter->generation);
    assert(m.chains == m.chain_drops && m.views == m.drops);
    m.zero_images = false;
}
static uint64_t fixture_run(bool depth, bool faults)
{
    memset(&m,0,sizeof(m)); m.extent = (struct zvp_extent){640,480};
    struct zvk_dispatch frames = frame_dispatch();
    struct zvp_dispatch dispatch = present_dispatch();
    struct zvp_device device = {&frames,&dispatch,&m,device_handle(),queue_handle(),0,10,2.0f};
    struct zvp_presenter presenter;
    assert(zvp_init(&presenter,&device) == ZVP_OK);
    assert(m.chains == 0 && presenter.generation == 0);
    if (faults) invalid_chain_checks(&presenter);
    assert(zvp_resize(&presenter,m.extent) == ZVP_OK);
    assert(presenter.image_count == 2 && presenter.generation != 0);
    struct scene scene; scene_make(&scene,&presenter,depth);
    unsigned acquires = m.acquires;
    scene.pipeline.handle = 0;
    struct zvp_result rejected;
    assert(zvp_execute(&presenter,&scene.frame,&rejected) == ZVP_UNBOUND);
    assert(m.acquires == acquires && !m.draws && !m.submits);
    scene.pipeline.handle = 801;
    uint64_t digest = 0; rendered(&presenter,&scene,&digest);
    rendered(&presenter,&scene,&digest);
    wrapper_check(&presenter,&scene,digest);
    if (!depth) discard_check(&presenter,&scene);
    if (faults) {
        resize_checks(&presenter,&scene);
        uint64_t resized = 0; rendered(&presenter,&scene,&resized);
        recovery_checks(&presenter,&scene,&device);
    }
    scene_drop(&scene);
    assert(zvp_destroy(&presenter) == ZVP_OK);
    assert(m.views == m.drops && m.chains == m.chain_drops && m.creates == m.destroys);
    assert(m.uploads == (faults ? 2u : 1u) && m.releases == m.uploads);
    assert(m.pipeline_creates == m.uploads && m.pipeline_drops == m.pipeline_creates);
    return digest;
}
#endif
