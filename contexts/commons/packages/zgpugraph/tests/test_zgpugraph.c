/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#undef NDEBUG
#include <assert.h>
#include "zgpugraph/zgpugraph.h"
#include <inttypes.h>
#include <stdio.h>
#include <string.h>

#define OK(expr) assert((expr) == ZGPUGRAPH_OK)

static uint32_t pass(struct zgpugraph *g, enum zgpugraph_queue queue)
{
    uint32_t id;
    OK(zgpugraph_add_pass(g, queue, &id));
    return id;
}

static struct zgpugraph_resource_desc desc(uint64_t size, uint64_t alignment,
    bool transient, bool external)
{
    return (struct zgpugraph_resource_desc){
        .size = size, .alignment = alignment, .initial_layout = ZGPUGRAPH_LAYOUT_GENERAL,
        .initial_queue = ZGPUGRAPH_QUEUE_GRAPHICS, .transient = transient,
        .external_output = external
    };
}

static uint32_t resource(struct zgpugraph *g, uint64_t size, uint64_t alignment,
    bool transient, bool external)
{
    struct zgpugraph_resource_desc d = desc(size, alignment, transient, external);
    d.initial_layout = ZGPUGRAPH_LAYOUT_UNDEFINED;
    uint32_t id;
    OK(zgpugraph_add_resource(g, &d, &id));
    return id;
}

static void edge(struct zgpugraph *g, uint32_t p, uint32_t r,
    enum zgpugraph_edge_type type, enum zgpugraph_layout layout, uint32_t access)
{
    OK(zgpugraph_add_edge(g, p, r, type, layout, access));
}

static uint32_t pos(const struct zgpugraph_compiled *c, uint32_t pass_id)
{
    for (uint32_t i = 0; i < c->pass_count; ++i)
        if (c->passes[i].id == pass_id) return i;
    return ZGPUGRAPH_NONE;
}

static const struct zgpugraph_allocation *allocation(
    const struct zgpugraph_compiled *c, uint32_t resource_id)
{
    for (uint32_t i = 0; i < c->allocation_count; ++i)
        if (c->allocations[i].resource == resource_id) return &c->allocations[i];
    assert(false);
    return NULL;
}

static void check_allocations(const struct zgpugraph_compiled *c)
{
    for (uint32_t i = 0; i < c->allocation_count; ++i) {
        const struct zgpugraph_allocation *a = &c->allocations[i];
        assert(a->first_use <= a->last_use && a->offset % a->alignment == 0);
        for (uint32_t j = i + 1; j < c->allocation_count; ++j) {
            const struct zgpugraph_allocation *b = &c->allocations[j];
            bool live = a->first_use <= b->last_use && b->first_use <= a->last_use;
            if (live) assert(a->offset + a->size <= b->offset ||
                             b->offset + b->size <= a->offset);
        }
    }
}

static uint64_t deferred_graph(void)
{
    struct zgpugraph g;
    OK(zgpugraph_init(&g));
    uint32_t shadow = resource(&g, 256, 64, true, false);
    uint32_t gbuffer = resource(&g, 256, 64, true, false);
    uint32_t depth = resource(&g, 128, 64, true, false);
    uint32_t ssao = resource(&g, 128, 64, true, false);
    uint32_t light = resource(&g, 256, 64, true, false);
    uint32_t output = resource(&g, 1, 1, false, true);
    uint32_t dead = resource(&g, 64, 64, true, false);
    uint32_t p0 = pass(&g, ZGPUGRAPH_QUEUE_GRAPHICS);
    uint32_t p1 = pass(&g, ZGPUGRAPH_QUEUE_GRAPHICS);
    uint32_t p2 = pass(&g, ZGPUGRAPH_QUEUE_ASYNC_COMPUTE);
    uint32_t p3 = pass(&g, ZGPUGRAPH_QUEUE_GRAPHICS);
    uint32_t p4 = pass(&g, ZGPUGRAPH_QUEUE_GRAPHICS);
    uint32_t p5 = pass(&g, ZGPUGRAPH_QUEUE_GRAPHICS);
    uint32_t p6 = pass(&g, ZGPUGRAPH_QUEUE_TRANSFER);
    edge(&g, p0, shadow, ZGPUGRAPH_WRITE, ZGPUGRAPH_LAYOUT_DEPTH_ATTACHMENT,
         ZGPUGRAPH_ACCESS_DEPTH_WRITE);
    edge(&g, p1, gbuffer, ZGPUGRAPH_WRITE, ZGPUGRAPH_LAYOUT_COLOR_ATTACHMENT,
         ZGPUGRAPH_ACCESS_COLOR_WRITE);
    edge(&g, p1, depth, ZGPUGRAPH_WRITE, ZGPUGRAPH_LAYOUT_DEPTH_ATTACHMENT,
         ZGPUGRAPH_ACCESS_DEPTH_WRITE);
    edge(&g, p2, depth, ZGPUGRAPH_READ, ZGPUGRAPH_LAYOUT_SHADER_READ,
         ZGPUGRAPH_ACCESS_SHADER_READ);
    edge(&g, p2, ssao, ZGPUGRAPH_WRITE, ZGPUGRAPH_LAYOUT_GENERAL,
         ZGPUGRAPH_ACCESS_SHADER_WRITE);
    uint32_t reads[] = {shadow, gbuffer, depth, ssao};
    for (uint32_t i = 0; i < 4; ++i)
        edge(&g, p3, reads[i], ZGPUGRAPH_READ, ZGPUGRAPH_LAYOUT_SHADER_READ,
             ZGPUGRAPH_ACCESS_SHADER_READ);
    edge(&g, p3, light, ZGPUGRAPH_WRITE, ZGPUGRAPH_LAYOUT_COLOR_ATTACHMENT,
         ZGPUGRAPH_ACCESS_COLOR_WRITE);
    edge(&g, p4, light, ZGPUGRAPH_READ, ZGPUGRAPH_LAYOUT_SHADER_READ,
         ZGPUGRAPH_ACCESS_SHADER_READ);
    edge(&g, p4, output, ZGPUGRAPH_WRITE, ZGPUGRAPH_LAYOUT_COLOR_ATTACHMENT,
         ZGPUGRAPH_ACCESS_COLOR_WRITE);
    edge(&g, p5, output, ZGPUGRAPH_PRESENT, ZGPUGRAPH_LAYOUT_PRESENT,
         ZGPUGRAPH_ACCESS_PRESENT);
    edge(&g, p6, dead, ZGPUGRAPH_WRITE, ZGPUGRAPH_LAYOUT_TRANSFER_DST,
         ZGPUGRAPH_ACCESS_TRANSFER_WRITE);
    OK(zgpugraph_compile(&g));
    const struct zgpugraph_compiled *c = zgpugraph_get_compiled(&g);
    assert(c && c->pass_count == 6 && pos(c, p6) == ZGPUGRAPH_NONE);
    for (uint32_t i = 0; i < 6; ++i) assert(c->passes[i].id == i);
    for (uint32_t i = 0; i < g.dependency_count; ++i) {
        struct zgpugraph_dependency d = g.dependencies[i];
        if (pos(c, d.after) != ZGPUGRAPH_NONE)
            assert(pos(c, d.before) < pos(c, d.after));
    }
    check_allocations(c);
    uint64_t digest = zgpugraph_digest(&g);
    assert(digest != 0);
    OK(zgpugraph_compile(&g));
    assert(zgpugraph_digest(&g) == digest);
    return digest;
}

static void cycle_is_transactional(void)
{
    struct zgpugraph g;
    OK(zgpugraph_init(&g));
    uint32_t output = resource(&g, 1, 1, false, true);
    uint32_t p0 = pass(&g, ZGPUGRAPH_QUEUE_GRAPHICS);
    uint32_t p1 = pass(&g, ZGPUGRAPH_QUEUE_ASYNC_COMPUTE);
    edge(&g, p0, output, ZGPUGRAPH_WRITE, ZGPUGRAPH_LAYOUT_GENERAL,
         ZGPUGRAPH_ACCESS_SHADER_WRITE);
    edge(&g, p1, output, ZGPUGRAPH_WRITE, ZGPUGRAPH_LAYOUT_GENERAL,
         ZGPUGRAPH_ACCESS_SHADER_WRITE);
    OK(zgpugraph_compile(&g));
    struct zgpugraph_compiled saved = g.compiled;
    OK(zgpugraph_add_dependency(&g, p1, p0));
    assert(zgpugraph_compile(&g) == ZGPUGRAPH_CYCLE);
    assert(memcmp(&saved, &g.compiled, sizeof(saved)) == 0);
    assert(zgpugraph_digest(&g) == saved.digest);
}

static void cross_queue_sync(void)
{
    struct zgpugraph g;
    OK(zgpugraph_init(&g));
    struct zgpugraph_resource_desc d = desc(256, 64, false, true);
    d.initial_layout = ZGPUGRAPH_LAYOUT_UNDEFINED;
    uint32_t image;
    OK(zgpugraph_add_resource(&g, &d, &image));
    uint32_t p0 = pass(&g, ZGPUGRAPH_QUEUE_GRAPHICS);
    uint32_t p1 = pass(&g, ZGPUGRAPH_QUEUE_ASYNC_COMPUTE);
    uint32_t p2 = pass(&g, ZGPUGRAPH_QUEUE_ASYNC_COMPUTE);
    uint32_t p3 = pass(&g, ZGPUGRAPH_QUEUE_GRAPHICS);
    edge(&g, p0, image, ZGPUGRAPH_WRITE, ZGPUGRAPH_LAYOUT_COLOR_ATTACHMENT,
         ZGPUGRAPH_ACCESS_COLOR_WRITE);
    edge(&g, p1, image, ZGPUGRAPH_READ, ZGPUGRAPH_LAYOUT_SHADER_READ,
         ZGPUGRAPH_ACCESS_SHADER_READ);
    edge(&g, p2, image, ZGPUGRAPH_READ, ZGPUGRAPH_LAYOUT_SHADER_READ,
         ZGPUGRAPH_ACCESS_SHADER_READ);
    edge(&g, p3, image, ZGPUGRAPH_PRESENT, ZGPUGRAPH_LAYOUT_PRESENT,
         ZGPUGRAPH_ACCESS_PRESENT);
    OK(zgpugraph_add_dependency(&g, p1, p2));
    OK(zgpugraph_add_dependency(&g, p2, p3));
    OK(zgpugraph_compile(&g));
    const struct zgpugraph_compiled *c = zgpugraph_get_compiled(&g);
    assert(c->barrier_count == 3 && c->wait_count == 2 && c->signal_count == 2);
    const struct zgpugraph_compiled_pass *producer = &c->passes[pos(c, p0)];
    const struct zgpugraph_compiled_pass *consumer = &c->passes[pos(c, p1)];
    assert(producer->signal_count == 1 && consumer->wait_count == 1);
    const struct zgpugraph_semaphore *signal = &c->signals[producer->first_signal];
    const struct zgpugraph_semaphore *wait = &c->waits[consumer->first_wait];
    assert(signal->id == wait->id && signal->pass == p0 && wait->pass == p1);
    assert(signal->other_pass == p1 && wait->other_pass == p0);
    assert(signal->queue == ZGPUGRAPH_QUEUE_GRAPHICS);
    assert(wait->queue == ZGPUGRAPH_QUEUE_ASYNC_COMPUTE);
    const struct zgpugraph_barrier *b = &c->barriers[consumer->first_barrier];
    assert(consumer->barrier_count == 1 && b->hazard == ZGPUGRAPH_HAZARD_RAW);
    assert(b->src_queue == ZGPUGRAPH_QUEUE_GRAPHICS &&
           b->dst_queue == ZGPUGRAPH_QUEUE_ASYNC_COMPUTE);
    assert(b->old_layout == ZGPUGRAPH_LAYOUT_COLOR_ATTACHMENT &&
           b->new_layout == ZGPUGRAPH_LAYOUT_SHADER_READ);
    assert(b->src_access == ZGPUGRAPH_ACCESS_COLOR_WRITE &&
           b->dst_access == ZGPUGRAPH_ACCESS_SHADER_READ);
    assert(b->flags == (ZGPUGRAPH_BARRIER_LAYOUT | ZGPUGRAPH_BARRIER_OWNERSHIP));
    assert(c->passes[pos(c, p2)].barrier_count == 0);
    assert(c->passes[pos(c, p2)].signal_count == 1);
    assert(c->passes[pos(c, p3)].wait_count == 1);
}

static void hazard_sequence(uint32_t initial)
{
    struct zgpugraph g;
    OK(zgpugraph_init(&g));
    struct zgpugraph_resource_desc d = desc(64, 64, false, true);
    d.initial_access = initial;
    uint32_t image;
    OK(zgpugraph_add_resource(&g, &d, &image));
    for (uint32_t i = 0; i < 5; ++i) {
        uint32_t p = pass(&g, ZGPUGRAPH_QUEUE_GRAPHICS);
        bool write = i == 1 || i == 2 || i == 4;
        edge(&g, p, image, write ? ZGPUGRAPH_WRITE : ZGPUGRAPH_READ,
             ZGPUGRAPH_LAYOUT_GENERAL, write ? ZGPUGRAPH_ACCESS_SHADER_WRITE :
             ZGPUGRAPH_ACCESS_SHADER_READ);
    }
    OK(zgpugraph_compile(&g));
    const struct zgpugraph_compiled *c = zgpugraph_get_compiled(&g);
    const enum zgpugraph_hazard expected[] = {ZGPUGRAPH_HAZARD_WAR,
        ZGPUGRAPH_HAZARD_WAW, ZGPUGRAPH_HAZARD_RAW, ZGPUGRAPH_HAZARD_WAR};
    uint32_t first = initial == ZGPUGRAPH_ACCESS_SHADER_WRITE;
    assert(c->barrier_count == 4 + first && c->passes[0].barrier_count == first);
    if (first) assert(c->barriers[0].hazard == ZGPUGRAPH_HAZARD_RAW);
    for (uint32_t i = 0; i < 4; ++i) assert(c->barriers[first + i].hazard == expected[i]);
}

static void transient_aliasing(enum zgpugraph_queue queue)
{
    struct zgpugraph g;
    OK(zgpugraph_init(&g));
    uint32_t a = resource(&g, 100, 64, true, false);
    uint32_t b = resource(&g, 200, 128, true, false);
    uint32_t c = resource(&g, 100, 64, true, false);
    uint32_t output = resource(&g, 1, 1, false, true);
    uint32_t p0 = pass(&g, ZGPUGRAPH_QUEUE_GRAPHICS), p1 = pass(&g, queue);
    uint32_t p2 = pass(&g, ZGPUGRAPH_QUEUE_TRANSFER), p3 = pass(&g, ZGPUGRAPH_QUEUE_GRAPHICS);
    edge(&g, p0, a, ZGPUGRAPH_WRITE, ZGPUGRAPH_LAYOUT_GENERAL, ZGPUGRAPH_ACCESS_SHADER_WRITE);
    edge(&g, p1, a, ZGPUGRAPH_READ, ZGPUGRAPH_LAYOUT_GENERAL, ZGPUGRAPH_ACCESS_SHADER_READ);
    edge(&g, p1, b, ZGPUGRAPH_WRITE, ZGPUGRAPH_LAYOUT_GENERAL, ZGPUGRAPH_ACCESS_SHADER_WRITE);
    edge(&g, p2, b, ZGPUGRAPH_READ, ZGPUGRAPH_LAYOUT_TRANSFER_SRC, ZGPUGRAPH_ACCESS_TRANSFER_READ);
    edge(&g, p2, c, ZGPUGRAPH_WRITE, ZGPUGRAPH_LAYOUT_TRANSFER_DST, ZGPUGRAPH_ACCESS_TRANSFER_WRITE);
    edge(&g, p3, c, ZGPUGRAPH_READ, ZGPUGRAPH_LAYOUT_TRANSFER_SRC, ZGPUGRAPH_ACCESS_TRANSFER_READ);
    edge(&g, p3, output, ZGPUGRAPH_WRITE, ZGPUGRAPH_LAYOUT_GENERAL, ZGPUGRAPH_ACCESS_SHADER_WRITE);
    OK(zgpugraph_compile(&g));
    const struct zgpugraph_compiled *result = zgpugraph_get_compiled(&g);
    const struct zgpugraph_allocation *aa = allocation(result, a);
    const struct zgpugraph_allocation *bb = allocation(result, b);
    const struct zgpugraph_allocation *cc = allocation(result, c);
    assert(aa->first_use == 0 && aa->last_use == 1);
    assert(bb->first_use == 1 && bb->last_use == 2);
    assert(cc->first_use == 2 && cc->last_use == 3);
    assert(aa->offset == cc->offset && bb->offset == 128);
    assert(result->heap_size == 328 && result->heap_size < 400);
    const struct zgpugraph_compiled_pass *use = &result->passes[cc->first_use];
    const struct zgpugraph_barrier *alias = &result->barriers[use->first_barrier];
    assert(use->barrier_count && (alias->flags & ZGPUGRAPH_BARRIER_ALIAS));
    assert(alias->pass == p2 && alias->resource == c && alias->src_queue == queue);
    assert(alias->old_layout == ZGPUGRAPH_LAYOUT_UNDEFINED);
    assert(alias->new_layout == ZGPUGRAPH_LAYOUT_TRANSFER_DST);
    assert(alias->src_access == ZGPUGRAPH_ACCESS_SHADER_READ);
    assert(alias->dst_access == ZGPUGRAPH_ACCESS_TRANSFER_WRITE);
    assert(use->wait_count == (queue != ZGPUGRAPH_QUEUE_TRANSFER));
    assert(alias->dst_queue == ZGPUGRAPH_QUEUE_TRANSFER && alias->hazard == ZGPUGRAPH_HAZARD_WAR);
    if (use->wait_count) assert(result->waits[use->first_wait].other_pass == p1);
    check_allocations(result);
}

static void unordered_queues_do_not_alias(void)
{
    struct zgpugraph g;
    OK(zgpugraph_init(&g));
    uint32_t a = resource(&g, 100, 64, true, false);
    uint32_t b = resource(&g, 100, 64, true, false);
    uint32_t out_a = resource(&g, 1, 1, false, true);
    uint32_t out_b = resource(&g, 1, 1, false, true);
    uint32_t p0 = pass(&g, ZGPUGRAPH_QUEUE_GRAPHICS);
    uint32_t p1 = pass(&g, ZGPUGRAPH_QUEUE_ASYNC_COMPUTE);
    uint32_t p2 = pass(&g, ZGPUGRAPH_QUEUE_GRAPHICS);
    uint32_t p3 = pass(&g, ZGPUGRAPH_QUEUE_ASYNC_COMPUTE);
    edge(&g, p0, a, ZGPUGRAPH_WRITE, ZGPUGRAPH_LAYOUT_GENERAL, ZGPUGRAPH_ACCESS_SHADER_WRITE);
    edge(&g, p1, b, ZGPUGRAPH_WRITE, ZGPUGRAPH_LAYOUT_GENERAL, ZGPUGRAPH_ACCESS_SHADER_WRITE);
    edge(&g, p2, out_a, ZGPUGRAPH_WRITE, ZGPUGRAPH_LAYOUT_GENERAL, ZGPUGRAPH_ACCESS_SHADER_WRITE);
    edge(&g, p3, out_b, ZGPUGRAPH_WRITE, ZGPUGRAPH_LAYOUT_GENERAL, ZGPUGRAPH_ACCESS_SHADER_WRITE);
    OK(zgpugraph_add_dependency(&g, p0, p2));
    OK(zgpugraph_add_dependency(&g, p1, p3));
    OK(zgpugraph_compile(&g));
    const struct zgpugraph_compiled *c = zgpugraph_get_compiled(&g);
    assert(allocation(c, a)->last_use == 0 && allocation(c, b)->first_use == 1);
    assert(allocation(c, a)->offset != allocation(c, b)->offset);
    check_allocations(c);
}

static void guards_and_overflow(void)
{
    assert(zgpugraph_init(NULL) == ZGPUGRAPH_INVALID_ARGUMENT);
    assert(zgpugraph_compile(NULL) == ZGPUGRAPH_INVALID_ARGUMENT);
    assert(!zgpugraph_get_compiled(NULL) && zgpugraph_digest(NULL) == 0);
    struct zgpugraph g;
    OK(zgpugraph_init(&g));
    assert(!zgpugraph_get_compiled(&g));
    uint32_t id = 7;
    struct zgpugraph_resource_desc d = desc(0, 64, false, false);
    assert(zgpugraph_add_resource(&g, &d, &id) == ZGPUGRAPH_INVALID_ARGUMENT && id == 7);
    d.size = 64; d.alignment = 3;
    assert(zgpugraph_add_resource(&g, &d, &id) == ZGPUGRAPH_INVALID_ARGUMENT);
    d.alignment = 64; d.transient = true; d.external_output = true;
    assert(zgpugraph_add_resource(&g, &d, &id) == ZGPUGRAPH_INVALID_ARGUMENT);
    uint32_t image = resource(&g, 64, 64, false, false);
    uint32_t p0 = pass(&g, ZGPUGRAPH_QUEUE_GRAPHICS);
    uint32_t p1 = pass(&g, ZGPUGRAPH_QUEUE_ASYNC_COMPUTE);
    assert(zgpugraph_add_edge(&g, 99, image, ZGPUGRAPH_READ,
        ZGPUGRAPH_LAYOUT_GENERAL, ZGPUGRAPH_ACCESS_SHADER_READ) == ZGPUGRAPH_INVALID_ARGUMENT);
    assert(zgpugraph_add_edge(&g, p0, image, ZGPUGRAPH_READ,
        ZGPUGRAPH_LAYOUT_GENERAL, ZGPUGRAPH_ACCESS_SHADER_WRITE) == ZGPUGRAPH_INVALID_ARGUMENT);
    assert(zgpugraph_add_edge(&g, p0, image, ZGPUGRAPH_PRESENT,
        ZGPUGRAPH_LAYOUT_GENERAL, ZGPUGRAPH_ACCESS_PRESENT) == ZGPUGRAPH_INVALID_ARGUMENT);
    edge(&g, p0, image, ZGPUGRAPH_READ, ZGPUGRAPH_LAYOUT_GENERAL, ZGPUGRAPH_ACCESS_SHADER_READ);
    assert(zgpugraph_add_edge(&g, p0, image, ZGPUGRAPH_READ,
        ZGPUGRAPH_LAYOUT_GENERAL, ZGPUGRAPH_ACCESS_SHADER_READ) == ZGPUGRAPH_CONFLICT);
    assert(zgpugraph_add_dependency(&g, p0, 99) == ZGPUGRAPH_INVALID_ARGUMENT);
    for (uint32_t i = 2; i < ZGPUGRAPH_MAX_PASSES; ++i)
        (void)pass(&g, ZGPUGRAPH_QUEUE_TRANSFER);
    assert(zgpugraph_add_pass(&g, ZGPUGRAPH_QUEUE_GRAPHICS, &id) == ZGPUGRAPH_CAPACITY);
    for (uint32_t i = 1; i < ZGPUGRAPH_MAX_RESOURCES; ++i)
        (void)resource(&g, 64, 64, false, false);
    assert(zgpugraph_add_resource(&g, &d, &id) == ZGPUGRAPH_INVALID_ARGUMENT);
    d.transient = false; d.external_output = false;
    assert(zgpugraph_add_resource(&g, &d, &id) == ZGPUGRAPH_CAPACITY);
    for (uint32_t i = 1; i < ZGPUGRAPH_MAX_EDGES; ++i)
        edge(&g, i % ZGPUGRAPH_MAX_PASSES, i / ZGPUGRAPH_MAX_PASSES,
             ZGPUGRAPH_READ, ZGPUGRAPH_LAYOUT_GENERAL, ZGPUGRAPH_ACCESS_SHADER_READ);
    assert(zgpugraph_add_edge(&g, p1, 4, ZGPUGRAPH_READ,
        ZGPUGRAPH_LAYOUT_GENERAL, ZGPUGRAPH_ACCESS_SHADER_READ) == ZGPUGRAPH_CAPACITY);
    OK(zgpugraph_init(&g));
    uint32_t huge = resource(&g, UINT64_MAX, 1, true, false);
    uint32_t next = resource(&g, 1, 1, true, false);
    uint32_t output = resource(&g, 1, 1, false, true);
    p0 = pass(&g, ZGPUGRAPH_QUEUE_GRAPHICS);
    p1 = pass(&g, ZGPUGRAPH_QUEUE_GRAPHICS);
    uint32_t p2 = pass(&g, ZGPUGRAPH_QUEUE_GRAPHICS);
    edge(&g, p0, huge, ZGPUGRAPH_WRITE, ZGPUGRAPH_LAYOUT_GENERAL, ZGPUGRAPH_ACCESS_SHADER_WRITE);
    edge(&g, p1, huge, ZGPUGRAPH_READ, ZGPUGRAPH_LAYOUT_GENERAL, ZGPUGRAPH_ACCESS_SHADER_READ);
    edge(&g, p1, next, ZGPUGRAPH_WRITE, ZGPUGRAPH_LAYOUT_GENERAL, ZGPUGRAPH_ACCESS_SHADER_WRITE);
    edge(&g, p2, next, ZGPUGRAPH_READ, ZGPUGRAPH_LAYOUT_GENERAL, ZGPUGRAPH_ACCESS_SHADER_READ);
    edge(&g, p2, output, ZGPUGRAPH_WRITE, ZGPUGRAPH_LAYOUT_GENERAL, ZGPUGRAPH_ACCESS_SHADER_WRITE);
    assert(zgpugraph_compile(&g) == ZGPUGRAPH_OVERFLOW && zgpugraph_digest(&g) == 0);
}

int main(void)
{
    uint64_t digest = deferred_graph();
    cycle_is_transactional();
    cross_queue_sync();
    hazard_sequence(ZGPUGRAPH_ACCESS_SHADER_READ);
    hazard_sequence(ZGPUGRAPH_ACCESS_SHADER_WRITE);
    transient_aliasing(ZGPUGRAPH_QUEUE_ASYNC_COMPUTE);
    transient_aliasing(ZGPUGRAPH_QUEUE_TRANSFER);
    unordered_queues_do_not_alias();
    guards_and_overflow();
    printf("%016" PRIx64 "\n", digest);
    return fflush(stdout) != 0;
}
