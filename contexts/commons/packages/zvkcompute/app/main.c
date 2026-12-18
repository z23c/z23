/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include <zvkcompute/zvkcompute.h>

#include <inttypes.h>
#include <stdio.h>

enum { UPLOAD, SHADOW, DEPTH, HIZ, CULL, FROXELS, GBUFFER, LIGHTING, POSTFX, PRESENT, DEBUG };
enum { OBJECTS, ATLAS, Z, PYRAMID, DRAWS, VOLUME, MATERIAL, HDR, SWAP, DEBUG_IMAGE };
enum {
    GENERAL = 1, COLOR = 2, DEPTH_ATTACHMENT = 3, SAMPLED = 5,
    INDIRECT = 0x2, FRAGMENT = 0x80, DEPTH_TESTS = 0x300, COLOR_OUTPUT = 0x400,
    COMPUTE = 0x800, COPY = 0x1000, INDIRECT_READ = 0x1, SHADER_READ = 0x20,
    SHADER_WRITE = 0x40, COLOR_WRITE = 0x100, DEPTH_WRITE = 0x400, TRANSFER_WRITE = 0x1000
};
#define MIB(n) (UINT64_C(n) * 1024 * 1024)
#define IMAGE(name, size) {name, ZVC_TILED_IMAGE, true, false, 0, 0, MIB(size), 65536}
#define BUFFER(name, size) {name, ZVC_BUFFER, true, false, 0, ZVC_FAMILY_IGNORED, MIB(size), 256}

static zvc_graph graph;
static zvc_workspace work;
static zvc_plan plan;
static const char *const queue_names[] = {"graphics", "async-compute", "transfer"};

static bool build_frame(void)
{
    static const zvc_pass passes[] = {
        {"Upload Objects", ZVC_TRANSFER, false}, {"Shadow", ZVC_GRAPHICS, false},
        {"DepthPrepass", ZVC_GRAPHICS, false}, {"Async Hi-Z", ZVC_COMPUTE, false},
        {"Async Cull", ZVC_COMPUTE, false}, {"Async Volumetric Froxels", ZVC_COMPUTE, false},
        {"GBuffer", ZVC_GRAPHICS, false}, {"Lighting", ZVC_GRAPHICS, false},
        {"PostFX", ZVC_COMPUTE, false}, {"Present", ZVC_GRAPHICS, true},
        {"Dead Debug", ZVC_GRAPHICS, false}
    };
    static const zvc_resource resources[] = {
        BUFFER("Scene objects", 4), IMAGE("Shadow atlas", 32), IMAGE("Main depth", 24),
        IMAGE("Hi-Z pyramid", 12), BUFFER("Indirect draws", 4), IMAGE("Froxel volume", 32),
        IMAGE("GBuffer material", 32), IMAGE("HDR scene", 32),
        {"Swapchain", ZVC_TILED_IMAGE, false, true, ZVC_LAYOUT_PRESENT, ZVC_FAMILY_IGNORED, 0, 0},
        IMAGE("Debug surface", 64)
    };
    static const zvc_use uses[] = {
        {UPLOAD, OBJECTS, 0, COPY, 0, TRANSFER_WRITE},
        {SHADOW, ATLAS, DEPTH_ATTACHMENT, DEPTH_TESTS, 0, DEPTH_WRITE},
        {DEPTH, Z, DEPTH_ATTACHMENT, DEPTH_TESTS, 0, DEPTH_WRITE},
        {HIZ, Z, SAMPLED, COMPUTE, SHADER_READ, 0},
        {HIZ, PYRAMID, GENERAL, COMPUTE, 0, SHADER_WRITE},
        {CULL, OBJECTS, 0, COMPUTE, SHADER_READ, 0},
        {CULL, PYRAMID, SAMPLED, COMPUTE, SHADER_READ, 0},
        {CULL, DRAWS, 0, COMPUTE, 0, SHADER_WRITE},
        {FROXELS, ATLAS, SAMPLED, COMPUTE, SHADER_READ, 0},
        {FROXELS, VOLUME, GENERAL, COMPUTE, 0, SHADER_WRITE},
        {GBUFFER, DRAWS, 0, INDIRECT, INDIRECT_READ, 0},
        {GBUFFER, MATERIAL, COLOR, COLOR_OUTPUT, 0, COLOR_WRITE},
        {LIGHTING, MATERIAL, SAMPLED, FRAGMENT, SHADER_READ, 0},
        {LIGHTING, VOLUME, SAMPLED, FRAGMENT, SHADER_READ, 0},
        {LIGHTING, HDR, COLOR, COLOR_OUTPUT, 0, COLOR_WRITE},
        {POSTFX, HDR, SAMPLED, COMPUTE, SHADER_READ, 0},
        {POSTFX, SWAP, GENERAL, COMPUTE, 0, SHADER_WRITE},
        {PRESENT, SWAP, ZVC_LAYOUT_PRESENT, ZVC_ALL_COMMANDS, 0, 0},
        {DEBUG, MATERIAL, SAMPLED, FRAGMENT, SHADER_READ, 0},
        {DEBUG, DEBUG_IMAGE, COLOR, COLOR_OUTPUT, 0, COLOR_WRITE}
    };

    zvc_graph_init(&graph);
    for (unsigned i = 0; i < sizeof passes / sizeof passes[0]; ++i)
        if (zvc_add_pass(&graph, passes[i], NULL) != ZVC_OK)
            return false;
    for (unsigned i = 0; i < sizeof resources / sizeof resources[0]; ++i)
        if (zvc_add_resource(&graph, resources[i], NULL) != ZVC_OK)
            return false;
    for (unsigned i = 0; i < sizeof uses / sizeof uses[0]; ++i)
        if (zvc_add_use(&graph, uses[i]) != ZVC_OK)
            return false;
    return true;
}

static uint64_t hash_fields(uint64_t hash, const uint64_t *fields, size_t count)
{
    for (size_t i = 0; i < count; ++i) {
        uint64_t value = fields[i];
        for (unsigned b = 0; b < 8; ++b) {
            hash = (hash ^ (value & 255u)) * UINT64_C(1099511628211);
            value >>= 8;
        }
    }
    return hash;
}

#define HASH(fields) hash_fields(hash, fields, sizeof fields / sizeof fields[0])

static uint64_t digest(void)
{
    uint64_t hash = UINT64_C(14695981039346656037);
    for (unsigned i = 0; i < plan.count; ++i) {
        unsigned p = plan.order[i];
        const zvc_submission *s = &plan.submissions[p];
        const uint64_t fields[] = {
            p, graph.passes[p].queue, s->wave, s->signal, s->execution_before,
            s->alias_before, s->wait[0], s->wait[1], s->wait[2]
        };
        hash = HASH(fields);
    }
    for (unsigned i = 0; i < plan.barrier_count; ++i) {
        const zvc_barrier *b = &plan.barriers[i];
        const uint64_t fields[] = {
            b->pass, b->resource, b->kind, b->hazards, b->old_layout, b->new_layout,
            b->src_family, b->dst_family, b->src_stage, b->src_access, b->dst_stage, b->dst_access
        };
        hash = HASH(fields);
    }
    for (unsigned r = 0; r < graph.resource_count; ++r) {
        const zvc_allocation *a = &plan.heap.allocations[r];
        const uint64_t fields[] = {a->first_pass, a->last_pass, a->offset, a->size, a->alignment};
        hash = HASH(fields);
    }
    const uint64_t totals[] = {plan.heap.bytes, plan.heap.unaliased_bytes};
    return HASH(totals);
}

static void print_barriers(unsigned pass)
{
    static const char *const phase[] = {"before", "release", "acquire"};
    for (unsigned i = 0; i < plan.barrier_count; ++i) {
        const zvc_barrier *b = &plan.barriers[i];
        if (b->pass != pass)
            continue;
        printf("    %s %s hazards=%02x stage/access=%" PRIx64 "/%" PRIx64
               " -> %" PRIx64 "/%" PRIx64 " layout=%" PRIu32 " -> %" PRIu32
               " family=%" PRIu32 " -> %" PRIu32 "\n",
               phase[b->kind], graph.resources[b->resource].name, b->hazards,
               b->src_stage, b->src_access, b->dst_stage, b->dst_access,
               b->old_layout, b->new_layout, b->src_family, b->dst_family);
    }
}

static void print_pass(unsigned pass)
{
    const char *queue = queue_names[graph.passes[pass].queue];
    const zvc_submission *s = &plan.submissions[pass];
    printf("  [%s] %s\n", queue, graph.passes[pass].name);
    for (unsigned q = 0; q < ZVC_QUEUE_COUNT; ++q) {
        if (s->wait[q])
            printf("    wait %s:%" PRIu64 " ALL_COMMANDS\n", queue_names[q], s->wait[q]);
    }
    if (s->alias_before)
        puts("    alias memory barrier");
    else if (s->execution_before)
        puts("    explicit execution barrier");
    print_barriers(pass);
    if (s->signal)
        printf("    signal %s:%" PRIu64 " ALL_COMMANDS\n", queue, s->signal);
}

int main(void)
{
    const zvc_config config = {{0, 1, 2}, {0, 0, 0}, 65536};
    if (!build_frame()) {
        fputs("Could not build the demo frame graph\n", stderr);
        return 1;
    }
    zvc_result result = zvc_compile(&graph, &config, &work, &plan);
    if (result != ZVC_OK || !zvc_verify_heap(&graph, &config, &plan)) {
        fprintf(stderr, "Frame compilation or heap verification failed (%d)\n", result);
        return 1;
    }
    printf("%u of %u passes live, %u resource barriers\n",
           (unsigned)plan.count, (unsigned)graph.pass_count, (unsigned)plan.barrier_count);
    for (unsigned wave = 0; wave < plan.wave_count; ++wave) {
        printf("Wave %u\n", wave);
        for (unsigned i = 0; i < plan.count; ++i) {
            unsigned pass = plan.order[i];
            if (plan.submissions[pass].wave == wave)
                print_pass(pass);
        }
    }
    printf("Transient VRAM peak %" PRIu64 " / %" PRIu64 " bytes, %.2f%% saved\n",
           plan.heap.bytes, plan.heap.unaliased_bytes, zvc_savings_percent(&plan.heap));
    printf("Plan digest %016" PRIx64 "\n", digest());
    return 0;
}
