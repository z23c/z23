/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include <zvkcompute/zvkcompute.h>

#include <assert.h>
#include <stdio.h>

enum {
    COPY = 0x1000, COMPUTE = 0x800, FRAGMENT = 0x80, INDIRECT = 2,
    TRANSFER_WRITE = 0x1000, SHADER_READ = 0x20, SHADER_WRITE = 0x40,
    INDIRECT_READ = 1, GENERAL = 1, SAMPLED = 5
};

static zvc_graph graph;
static zvc_plan plan;
static zvc_workspace work;
static zvc_config config;

static void reset(void)
{
    zvc_graph_init(&graph);
    config = (zvc_config){{0, 1, 2}, {10, 20, 30}, 65536};
}

static uint16_t pass(zvc_queue queue, bool sink)
{
    uint16_t id;
    assert(zvc_add_pass(&graph, (zvc_pass){"pass", queue, sink}, &id) == ZVC_OK);
    return id;
}

static uint16_t resource(zvc_kind kind, bool transient, bool sink, uint32_t family,
                         uint64_t size, uint64_t alignment)
{
    uint16_t id;
    zvc_resource r = {"resource", kind, transient, sink, 0, family, size, alignment};
    assert(zvc_add_resource(&graph, r, &id) == ZVC_OK);
    return id;
}

static void use(uint16_t p, uint16_t r, uint32_t layout, uint64_t stage,
                uint64_t read, uint64_t write)
{
    assert(zvc_add_use(&graph, (zvc_use){p, r, layout, stage, read, write}) == ZVC_OK);
}

static zvc_result compile(void)
{
    return zvc_compile(&graph, &config, &work, &plan);
}

static void culling_and_valid_order(void)
{
    reset();
    uint16_t dead = pass(ZVC_GRAPHICS, false), writer = pass(ZVC_GRAPHICS, false);
    uint16_t sink = pass(ZVC_GRAPHICS, true), before = pass(ZVC_GRAPHICS, false);
    uint16_t output = resource(ZVC_BUFFER, false, true, 0, 0, 0);
    uint16_t scratch = resource(ZVC_BUFFER, true, false, 0, 256, 256);
    use(dead, output, 0, COPY, 0, TRANSFER_WRITE);
    use(dead, scratch, 0, COPY, 0, TRANSFER_WRITE);
    use(writer, output, 0, COPY, 0, TRANSFER_WRITE);
    assert(zvc_require(&graph, sink, before) == ZVC_OK);
    assert(compile() == ZVC_OK);
    assert(plan.count == 3 && plan.order[0] == writer && plan.order[1] == before);
    assert(plan.order[2] == sink && plan.submissions[sink].execution_before);
    assert(plan.barrier_count == 0 && plan.heap.allocations[scratch].first_pass == ZVC_NONE);
    assert(zvc_verify_heap(&graph, &config, &plan));
}

static void cycles(void)
{
    reset();
    uint16_t a = pass(ZVC_GRAPHICS, false), b = pass(ZVC_COMPUTE, false);
    assert(zvc_require(&graph, a, b) == ZVC_OK);
    assert(zvc_require(&graph, b, a) == ZVC_OK);
    assert(compile() == ZVC_CYCLE && !plan.count);
    reset();
    a = pass(ZVC_GRAPHICS, true);
    b = pass(ZVC_COMPUTE, true);
    uint16_t r = resource(ZVC_BUFFER, false, false, ZVC_FAMILY_IGNORED, 0, 0);
    use(a, r, 0, COPY, 0, TRANSFER_WRITE);
    use(b, r, 0, COMPUTE, SHADER_READ, 0);
    assert(zvc_require(&graph, a, b) == ZVC_OK);
    assert(compile() == ZVC_CYCLE);
}

static void same_queue_hazards(void)
{
    reset();
    uint16_t r = resource(ZVC_BUFFER, false, false, 0, 0, 0);
    uint16_t war = resource(ZVC_BUFFER, false, false, 0, 0, 0);
    use(pass(ZVC_GRAPHICS, true), r, 0, COPY, 0, TRANSFER_WRITE);
    use(pass(ZVC_GRAPHICS, true), r, 0, FRAGMENT, SHADER_READ, 0);
    use(pass(ZVC_GRAPHICS, true), r, 0, INDIRECT, INDIRECT_READ, 0);
    use(pass(ZVC_GRAPHICS, true), r, 0, COMPUTE, 0, SHADER_WRITE);
    use(pass(ZVC_GRAPHICS, true), r, 0, COPY, 0, TRANSFER_WRITE);
    use(2, war, 0, FRAGMENT, SHADER_READ, 0);
    use(4, war, 0, COPY, 0, TRANSFER_WRITE);
    assert(compile() == ZVC_OK && plan.barrier_count == 4);
    const zvc_barrier *b = plan.barriers;
    assert(b[0].pass == 1 && b[0].hazards == ZVC_RAW);
    assert(b[0].src_stage == COPY && b[0].src_access == TRANSFER_WRITE);
    assert(b[0].dst_stage == (FRAGMENT | INDIRECT) && b[0].dst_access == (SHADER_READ | INDIRECT_READ));
    assert(b[1].pass == 3 && b[1].hazards == (ZVC_WAR | ZVC_WAW));
    assert(b[1].src_stage == (FRAGMENT | INDIRECT | COPY) && b[1].src_access == TRANSFER_WRITE);
    assert(b[1].dst_stage == COMPUTE && b[1].dst_access == SHADER_WRITE);
    assert(b[2].hazards == ZVC_WAW && b[2].src_access == SHADER_WRITE);
    assert(b[2].dst_access == TRANSFER_WRITE);
    assert(b[3].hazards == ZVC_WAR && b[3].src_stage == FRAGMENT && b[3].dst_stage == COPY);
    assert(!b[3].src_access && !b[3].dst_access);
    assert(b[3].src_family == ZVC_FAMILY_IGNORED && b[3].dst_family == ZVC_FAMILY_IGNORED);
}

static void timeline_readers(void)
{
    reset();
    uint16_t r = resource(ZVC_BUFFER, true, false, ZVC_FAMILY_IGNORED, 256, 256);
    use(pass(ZVC_COMPUTE, true), r, 0, COMPUTE, 0, SHADER_WRITE);
    use(pass(ZVC_GRAPHICS, true), r, 0, FRAGMENT, SHADER_READ, 0);
    use(pass(ZVC_GRAPHICS, true), r, 0, INDIRECT, INDIRECT_READ, 0);
    use(pass(ZVC_COMPUTE, true), r, 0, COMPUTE, 0, SHADER_WRITE);
    assert(compile() == ZVC_OK && plan.barrier_count == 0);
    for (unsigned i = 0; i < 4; ++i)
        assert(plan.order[i] == i);
    const zvc_submission *p = plan.submissions;
    assert(p[0].signal == 21 && p[1].wait[ZVC_COMPUTE] == 21);
    assert(!p[2].wait[ZVC_COMPUTE] && p[2].signal == 12 && p[3].wait[ZVC_GRAPHICS] == 12);
    assert(p[2].wave == p[1].wave && p[3].wave > p[2].wave);
}

static void transitive_wait(void)
{
    reset();
    uint16_t a = pass(ZVC_GRAPHICS, true), b = pass(ZVC_COMPUTE, true), c = pass(ZVC_TRANSFER, true);
    assert(zvc_require(&graph, b, a) == ZVC_OK);
    assert(zvc_require(&graph, c, b) == ZVC_OK);
    assert(zvc_require(&graph, c, a) == ZVC_OK);
    assert(compile() == ZVC_OK);
    assert(!plan.submissions[c].wait[ZVC_GRAPHICS]);
    assert(plan.submissions[c].wait[ZVC_COMPUTE] == plan.submissions[b].signal);
    assert(plan.submissions[c].wave == 2 && plan.wave_count == 3);
}

static void check_ownership_pair(const zvc_barrier *b, uint16_t writer, uint16_t reader)
{
    assert(b[0].pass == writer && b[0].kind == ZVC_RELEASE && b[0].src_stage == COPY);
    assert(b[0].src_access == TRANSFER_WRITE && !b[0].dst_stage && !b[0].dst_access);
    assert(b[1].pass == reader && b[1].kind == ZVC_ACQUIRE && b[1].dst_stage == COMPUTE);
    assert(b[1].dst_access == SHADER_READ && !b[1].src_stage && !b[1].src_access);
    for (unsigned i = 0; i < 2; ++i) {
        assert(b[i].old_layout == GENERAL && b[i].new_layout == SAMPLED);
        assert(b[i].src_family == 2 && b[i].dst_family == 1);
        assert(b[i].hazards == (ZVC_RAW | ZVC_LAYOUT | ZVC_OWNERSHIP));
    }
}

static void ownership_and_present(void)
{
    reset();
    uint16_t r = resource(ZVC_TILED_IMAGE, false, true, 2, 0, 0);
    uint16_t writer = pass(ZVC_TRANSFER, false), reader = pass(ZVC_COMPUTE, false);
    uint16_t present = pass(ZVC_GRAPHICS, false);
    use(writer, r, GENERAL, COPY, 0, TRANSFER_WRITE);
    use(reader, r, SAMPLED, COMPUTE, SHADER_READ, 0);
    use(present, r, ZVC_LAYOUT_PRESENT, ZVC_ALL_COMMANDS, 0, 0);
    assert(zvc_require(&graph, present, reader) == ZVC_OK);
    assert(compile() == ZVC_OK && plan.count == 3 && plan.barrier_count == 5);
    const zvc_barrier *b = plan.barriers;
    assert(b[0].old_layout == ZVC_LAYOUT_UNDEFINED && b[0].new_layout == GENERAL);
    check_ownership_pair(b + 1, writer, reader);
    assert(b[4].new_layout == ZVC_LAYOUT_PRESENT && b[4].dst_access == 0);
    assert(plan.submissions[reader].wait[ZVC_TRANSFER] == 31);
    assert(plan.submissions[present].wait[ZVC_COMPUTE] == 21);
}

static void implicit_image_write(void)
{
    reset();
    uint16_t r = resource(ZVC_TILED_IMAGE, false, false, 0, 0, 0);
    graph.resources[r].initial_layout = GENERAL;
    use(pass(ZVC_GRAPHICS, true), r, SAMPLED, FRAGMENT, SHADER_READ, 0);
    use(pass(ZVC_GRAPHICS, true), r, SAMPLED, FRAGMENT, SHADER_READ, 0);
    use(pass(ZVC_GRAPHICS, true), r, GENERAL, COMPUTE, 0, SHADER_WRITE);
    assert(compile() == ZVC_OK && plan.barrier_count == 2);
    assert(plan.barriers[0].pass == 0 && plan.barriers[0].hazards == ZVC_LAYOUT);
    assert(plan.barriers[1].pass == 2 && plan.barriers[1].hazards == (ZVC_WAR | ZVC_LAYOUT));
    assert(plan.barriers[1].src_access == 0 && plan.barriers[1].dst_access == SHADER_WRITE);
    assert(plan.order[1] == 1);
}

static void alias_cases(void)
{
    reset();
    for (unsigned i = 0; i < 32; ++i) {
        zvc_kind kind = i % 2 ? ZVC_BUFFER : ZVC_TILED_IMAGE;
        zvc_queue q = (zvc_queue)(i % ZVC_QUEUE_COUNT);
        uint16_t r = resource(kind, true, false, ZVC_FAMILY_IGNORED, 512, 128);
        if (i % 2 == 0)
            pass(q, true);
        use((uint16_t)(i / 2), r, kind == ZVC_BUFFER ? 0 : GENERAL, COPY, 0, TRANSFER_WRITE);
    }
    assert(compile() == ZVC_OK && zvc_verify_heap(&graph, &config, &plan));
    assert(plan.heap.bytes == 65536 + 512 && plan.heap.saved_bytes > 0);
    assert(zvc_savings_percent(&plan.heap) > 90.0);
    for (unsigned i = 0; i < 32; ++i) {
        zvc_allocation a = plan.heap.allocations[i];
        assert(a.first_pass == i / 2 && a.last_pass == i / 2);
        assert(a.offset % (i % 2 ? 256 : 65536) == 0);
    }
    assert(plan.submissions[1].wait[ZVC_GRAPHICS] == 11);
    assert(plan.submissions[3].alias_before);
    ++plan.heap.unaliased_bytes;
    ++plan.heap.saved_bytes;
    assert(!zvc_verify_heap(&graph, &config, &plan));
    --plan.heap.unaliased_bytes;
    --plan.heap.saved_bytes;
    plan.heap.allocations[1].offset = 256;
    assert(!zvc_verify_heap(&graph, &config, &plan));
}

static void alias_reader_fan_in(void)
{
    reset();
    uint16_t a = resource(ZVC_BUFFER, true, false, ZVC_FAMILY_IGNORED, 256, 256);
    uint16_t b = resource(ZVC_BUFFER, true, false, ZVC_FAMILY_IGNORED, 256, 256);
    use(pass(ZVC_TRANSFER, true), a, 0, COPY, 0, TRANSFER_WRITE);
    use(pass(ZVC_GRAPHICS, true), a, 0, FRAGMENT, SHADER_READ, 0);
    use(pass(ZVC_COMPUTE, true), a, 0, COMPUTE, SHADER_READ, 0);
    uint16_t reuse = pass(ZVC_GRAPHICS, true);
    use(reuse, b, 0, COPY, 0, TRANSFER_WRITE);
    assert(zvc_require(&graph, reuse, 2) == ZVC_OK);
    assert(compile() == ZVC_OK && zvc_verify_heap(&graph, &config, &plan));
    assert(plan.heap.bytes == 256 && plan.heap.unaliased_bytes == 512);
    assert(plan.submissions[reuse].alias_before && plan.submissions[reuse].wait[ZVC_COMPUTE] == 21);
    assert(plan.heap.allocations[a].last_pass == 2 && plan.heap.allocations[b].first_pass == 3);
}

static void bounds(void)
{
    reset();
    for (unsigned i = 0; i < ZVC_MAX_PASSES; ++i)
        assert(pass(ZVC_GRAPHICS, true) == i);
    assert(zvc_add_pass(&graph, graph.passes[0], NULL) == ZVC_LIMIT);
    for (unsigned i = 0; i < ZVC_MAX_RESOURCES; ++i)
        assert(resource(ZVC_BUFFER, false, false, 0, 0, 0) == i);
    assert(zvc_add_resource(&graph, graph.resources[0], NULL) == ZVC_LIMIT);
    for (unsigned i = 0; i < ZVC_MAX_USES; ++i)
        use((uint16_t)(i % ZVC_MAX_PASSES), (uint16_t)(i / ZVC_MAX_PASSES),
            0, FRAGMENT, SHADER_READ, 0);
    assert(zvc_add_use(&graph, graph.uses[0]) == ZVC_LIMIT);
    assert(compile() == ZVC_OK && plan.count == ZVC_MAX_PASSES);
    graph.uses[0].pass = ZVC_MAX_PASSES;
    assert(compile() == ZVC_INVALID && !plan.count && !plan.barrier_count);
    reset();
    uint16_t p = pass(ZVC_GRAPHICS, true);
    uint16_t r = resource(ZVC_BUFFER, true, false, 0, 256, 256);
    use(p, r, 0, COMPUTE, SHADER_READ, 0);
    assert(zvc_add_use(&graph, graph.uses[0]) == ZVC_INVALID);
    assert(compile() == ZVC_UNINITIALIZED && !plan.live);
    graph.uses[0].read = 0;
    graph.uses[0].write = SHADER_WRITE;
    config.timeline_base[ZVC_GRAPHICS] = UINT64_MAX;
    assert(compile() == ZVC_OVERFLOW && !plan.count);
    config.timeline_base[ZVC_GRAPHICS] = 0;
    graph.resources[r].size = UINT64_MAX;
    r = resource(ZVC_BUFFER, true, false, 0, 256, 256);
    use(p, r, 0, COMPUTE, 0, SHADER_WRITE);
    assert(compile() == ZVC_OVERFLOW && !plan.heap.bytes);
}

int main(void)
{
    culling_and_valid_order();
    cycles();
    same_queue_hazards();
    timeline_readers();
    transitive_wait();
    ownership_and_present();
    implicit_image_write();
    alias_cases();
    alias_reader_fan_in();
    bounds();
    puts("zvkcompute tests passed");
    return 0;
}
