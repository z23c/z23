/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#undef NDEBUG
#include <assert.h>
#include "zframegraph/zframegraph.h"
#include <inttypes.h>
#include <stdio.h>
#include <string.h>
enum { R = 12, P = 12, U = 40, D = 64, B = 96, S = 24 };
#define OK(call) assert((call) == ZFG_OK)
typedef struct {
    zfg_resource r[R];
    zfg_pass p[P];
    zfg_usage u[U];
    zfg_dependency d[D];
    zfg_scheduled_pass sp[P];
    zfg_barrier b[B];
    zfg_semaphore s[S];
    zfg_allocation a[R];
    _Alignas(64) unsigned char bytes[8192];
    zfg_graph g;
    zfg_workspace w;
    zfg_plan plan;
} fixture;
static void bind_plan(fixture *f)
{
    f->plan = (zfg_plan){
        .passes = f->sp, .pass_capacity = P, .barriers = f->b, .barrier_capacity = B,
        .semaphores = f->s, .semaphore_capacity = S,
        .allocations = f->a, .allocation_capacity = R
    };
}
static void open_fixture(fixture *f)
{
    memset(f, 0, sizeof *f);
    OK(zfg_init(&f->g, f->r, R, f->p, P, f->u, U, f->d, D));
    f->w = (zfg_workspace){ f->bytes, sizeof f->bytes };
    bind_plan(f);
}
static void resource(fixture *f, uint32_t id, uint64_t size)
{
    zfg_resource_desc d = { .id = id, .size = size, .alignment = 64,
        .initial_layout = ZFG_LAYOUT_UNDEFINED, .transient = 1 };
    OK(zfg_add_resource(&f->g, &d));
}
static void pass(fixture *f, uint32_t id, zfg_queue queue, uint32_t flags)
{
    zfg_pass_desc d = { id, queue, flags };
    OK(zfg_add_pass(&f->g, &d));
}
static void use(fixture *f, uint32_t p, uint32_t r, zfg_usage_type type,
                zfg_layout layout, uint32_t access)
{
    zfg_usage u = { p, r, type, layout, access };
    OK(zfg_add_usage(&f->g, &u));
}
static void scene(fixture *f)
{
    open_fixture(f);
    const uint64_t sizes[] = { 1024, 1024, 1024, 2048, 2048, 2048, 2048 };
    for (uint32_t i = 0; i < 7; ++i) resource(f, i, sizes[i]);
    zfg_resource_desc output = { .id = 7, .size = 256, .alignment = 64,
        .initial_layout = ZFG_LAYOUT_PRESENT, .initial_access = ZFG_ACCESS_PRESENT_READ,
        .external = 1 };
    OK(zfg_add_resource(&f->g, &output));
    resource(f, 8, 4096);
    for (uint32_t i = 0; i < 10; ++i)
        pass(f, i, i == 2 ? ZFG_ASYNC_COMPUTE : ZFG_GRAPHICS,
             i == 9 ? ZFG_PASS_SIDE_EFFECT : 0);
    use(f, 0, 0, ZFG_WRITE, ZFG_LAYOUT_DEPTH_STENCIL, ZFG_ACCESS_DEPTH_WRITE);
    use(f, 1, 1, ZFG_WRITE, ZFG_LAYOUT_DEPTH_STENCIL, ZFG_ACCESS_DEPTH_WRITE);
    use(f, 2, 1, ZFG_READ, ZFG_LAYOUT_SHADER_READ, ZFG_ACCESS_SHADER_READ);
    use(f, 2, 2, ZFG_WRITE, ZFG_LAYOUT_GENERAL, ZFG_ACCESS_SHADER_WRITE);
    use(f, 3, 3, ZFG_WRITE, ZFG_LAYOUT_COLOR_ATTACHMENT, ZFG_ACCESS_COLOR_WRITE);
    use(f, 4, 0, ZFG_READ, ZFG_LAYOUT_SHADER_READ, ZFG_ACCESS_SHADER_READ);
    use(f, 4, 2, ZFG_READ, ZFG_LAYOUT_SHADER_READ, ZFG_ACCESS_SHADER_READ);
    use(f, 4, 3, ZFG_READ, ZFG_LAYOUT_SHADER_READ, ZFG_ACCESS_SHADER_READ);
    use(f, 4, 4, ZFG_WRITE, ZFG_LAYOUT_COLOR_ATTACHMENT, ZFG_ACCESS_COLOR_WRITE);
    use(f, 5, 4, ZFG_READ, ZFG_LAYOUT_SHADER_READ, ZFG_ACCESS_SHADER_READ);
    use(f, 5, 5, ZFG_WRITE, ZFG_LAYOUT_GENERAL, ZFG_ACCESS_SHADER_WRITE);
    use(f, 6, 5, ZFG_READ, ZFG_LAYOUT_SHADER_READ, ZFG_ACCESS_SHADER_READ);
    use(f, 6, 6, ZFG_WRITE, ZFG_LAYOUT_GENERAL, ZFG_ACCESS_SHADER_WRITE);
    use(f, 7, 6, ZFG_READ, ZFG_LAYOUT_SHADER_READ, ZFG_ACCESS_SHADER_READ);
    use(f, 7, 7, ZFG_PRESENT, ZFG_LAYOUT_PRESENT, ZFG_ACCESS_PRESENT_READ);
    use(f, 8, 8, ZFG_WRITE, ZFG_LAYOUT_GENERAL, ZFG_ACCESS_SHADER_WRITE);
}
static zfg_barrier *barrier_at(fixture *f, uint32_t p, uint32_t r)
{
    for (size_t i = 0; i < f->plan.barrier_count; ++i)
        if (f->b[i].pass_id == p && f->b[i].resource_id == r) return &f->b[i];
    return NULL;
}
static zfg_allocation *allocation_at(fixture *f, uint32_t r)
{
    for (size_t i = 0; i < f->plan.allocation_count; ++i)
        if (f->a[i].resource_id == r) return &f->a[i];
    return NULL;
}
static int byte_overlap(const zfg_allocation *a, const zfg_allocation *b)
{
    return a->offset < b->offset ? b->offset - a->offset < a->size :
        a->offset - b->offset < b->size;
}
static void check_aliasing(fixture *f)
{
    uint64_t naive = 0, peak = 0;
    for (size_t i = 0; i < f->plan.allocation_count; ++i) {
        zfg_allocation *a = &f->a[i];
        naive += a->size;
        if (peak < a->offset + a->size) peak = a->offset + a->size;
        assert(a->offset % a->alignment == 0);
        for (size_t j = i + 1; j < f->plan.allocation_count; ++j) {
            zfg_allocation *b = &f->a[j];
            int time = a->first_schedule <= b->last_schedule &&
                b->first_schedule <= a->last_schedule;
            assert(!(time && byte_overlap(a, b)));
        }
    }
    assert(naive == f->plan.naive_bytes && peak == f->plan.peak_bytes);
}
static void check_schedule(fixture *f)
{
    uint32_t positions[P];
    for (uint32_t i = 0; i < P; ++i) positions[i] = ZFG_NIL;
    for (size_t i = 0; i < f->plan.pass_count; ++i) {
        positions[f->sp[i].pass_id] = (uint32_t)i;
        assert(f->sp[i].pass_id != 8);
    }
    assert(positions[9] != ZFG_NIL && allocation_at(f, 8) == NULL);
    for (uint32_t i = 0; i < f->g.dependency_count; ++i) {
        zfg_dependency d = f->d[i];
        if (positions[d.before] != ZFG_NIL && positions[d.after] != ZFG_NIL)
            assert(positions[d.before] < positions[d.after]);
    }
}
static void check_semaphores(fixture *f)
{
    zfg_semaphore *depth = &f->s[0], *ao = &f->s[1];
    assert(depth->resource_id == 1 && depth->signal_pass == 1 && depth->wait_pass == 2 &&
        depth->signal_queue == ZFG_GRAPHICS && depth->wait_queue == ZFG_ASYNC_COMPUTE &&
        depth->value == 1 && depth->flags == 0);
    assert(ao->resource_id == 2 && ao->signal_pass == 2 && ao->wait_pass == 4 &&
        ao->signal_queue == ZFG_ASYNC_COMPUTE && ao->wait_queue == ZFG_GRAPHICS &&
        ao->value == 2 && ao->flags == 0);
}
static void check_sync_barriers(fixture *f)
{
    zfg_barrier *b = barrier_at(f, 4, 2);
    assert(b && b->src_queue == ZFG_ASYNC_COMPUTE && b->dst_queue == ZFG_GRAPHICS);
    assert(b && b->old_layout == ZFG_LAYOUT_GENERAL && b->new_layout == ZFG_LAYOUT_SHADER_READ &&
        b->src_access == ZFG_ACCESS_SHADER_WRITE && b->dst_access == ZFG_ACCESS_SHADER_READ);
    b = barrier_at(f, 0, 0);
    assert(b && b->old_layout == ZFG_LAYOUT_UNDEFINED &&
        b->new_layout == ZFG_LAYOUT_DEPTH_STENCIL && b->src_access == ZFG_ACCESS_NONE &&
        b->dst_access == ZFG_ACCESS_DEPTH_WRITE && b->flags == ZFG_BARRIER_INITIAL);
}
static void check_alias(fixture *f, uint32_t p, uint32_t r, uint32_t previous)
{
    zfg_allocation *old = allocation_at(f, previous), *reused = allocation_at(f, r);
    zfg_barrier *b = barrier_at(f, p, r);
    assert(old && reused && old->offset == reused->offset && old->last_schedule < reused->first_schedule);
    assert(b && b->previous_resource == previous && b->old_layout == ZFG_LAYOUT_UNDEFINED &&
        b->new_layout == ZFG_LAYOUT_GENERAL && b->src_access == ZFG_ACCESS_SHADER_READ &&
        b->dst_access == ZFG_ACCESS_SHADER_WRITE && b->flags == ZFG_BARRIER_ALIAS &&
        b->offset == reused->offset);
    zfg_barrier *next = barrier_at(f, p + 1, r);
    assert(reused->offset != 0 && next && next->offset == reused->offset);
}
static void check_scene(fixture *f)
{
    OK(zfg_compile(&f->g, &f->w, &f->plan));
    assert(f->plan.pass_count == 9 && f->plan.allocation_count == 7);
    assert(f->plan.semaphore_count == 2);
    check_schedule(f); check_semaphores(f); check_sync_barriers(f);
    check_alias(f, 5, 5, 3); check_alias(f, 6, 6, 4);
    assert(f->plan.naive_bytes == 11264 && f->plan.peak_bytes == 7168 &&
        f->plan.peak_bytes < f->plan.naive_bytes && f->plan.saved_bytes == 4096);
    check_aliasing(f);
}
static void test_scene(void)
{
    static fixture a, b;
    scene(&a);
    check_scene(&a);
    scene(&b);
    b.r[8].desc.size = 1;
    check_scene(&b);
    assert(a.plan.digest == b.plan.digest);
    assert(a.plan.digest == UINT64_C(0x61a5013ca92a1e11));
    assert(memcmp(a.sp, b.sp, a.plan.pass_count * sizeof *a.sp) == 0);
    assert(memcmp(a.b, b.b, a.plan.barrier_count * sizeof *a.b) == 0);
    assert(memcmp(a.s, b.s, a.plan.semaphore_count * sizeof *a.s) == 0);
    assert(memcmp(a.a, b.a, a.plan.allocation_count * sizeof *a.a) == 0);
    printf("scene digest: %016" PRIx64 "\n", a.plan.digest);
}
static void test_cycle(void)
{
    fixture f;
    open_fixture(&f);
    for (uint32_t i = 0; i < 3; ++i) pass(&f, i, ZFG_GRAPHICS, 0);
    OK(zfg_add_dependency(&f.g, 0, 1));
    OK(zfg_add_dependency(&f.g, 1, 2));
    zfg_pass passes[P];
    zfg_dependency edges[D];
    memcpy(passes, f.p, sizeof passes);
    memcpy(edges, f.d, sizeof edges);
    uint32_t count = f.g.dependency_count;
    assert(zfg_add_dependency(&f.g, 2, 0) == ZFG_ERR_CYCLE);
    assert(f.g.dependency_count == count && memcmp(passes, f.p, sizeof passes) == 0 &&
        memcmp(edges, f.d, sizeof edges) == 0);
    assert(zfg_add_dependency(&f.g, 0, 0) == ZFG_ERR_SELF_LOOP);
    assert(f.g.dependency_count == count && memcmp(edges, f.d, sizeof edges) == 0);
    open_fixture(&f);
    resource(&f, 0, 64);
    pass(&f, 0, ZFG_GRAPHICS, 0);
    pass(&f, 1, ZFG_GRAPHICS, 0);
    use(&f, 0, 0, ZFG_WRITE, ZFG_LAYOUT_GENERAL, ZFG_ACCESS_SHADER_WRITE);
    OK(zfg_add_dependency(&f.g, 1, 0));
    zfg_usage usages[U];
    memcpy(usages, f.u, sizeof usages);
    memcpy(edges, f.d, sizeof edges);
    zfg_usage read = { 1, 0, ZFG_READ, ZFG_LAYOUT_SHADER_READ, ZFG_ACCESS_SHADER_READ };
    assert(zfg_add_usage(&f.g, &read) == ZFG_ERR_CYCLE);
    assert(f.g.usage_count == 1 && f.g.dependency_count == 1 &&
        memcmp(usages, f.u, sizeof usages) == 0 && memcmp(edges, f.d, sizeof edges) == 0);
}
static void test_empty_and_null(void)
{
    zfg_graph g = {0};
    zfg_plan plan = {0};
    zfg_workspace w = {0};
    OK(zfg_init(&g, NULL, 0, NULL, 0, NULL, 0, NULL, 0));
    OK(zfg_compile(&g, &w, &plan));
    assert(plan.pass_count == 0 && plan.barrier_count == 0 && plan.digest != 0);
    uint64_t digest = plan.digest;
    OK(zfg_compile(&g, &w, &plan));
    assert(plan.digest == digest);
    assert(zfg_init(NULL, NULL, 0, NULL, 0, NULL, 0, NULL, 0) == ZFG_ERR_ARG);
    assert(zfg_add_resource(&g, NULL) == ZFG_ERR_ARG);
    assert(zfg_add_pass(&g, NULL) == ZFG_ERR_ARG);
    assert(zfg_add_usage(&g, NULL) == ZFG_ERR_ARG);
    assert(zfg_compile(NULL, &w, &plan) == ZFG_ERR_ARG);
    assert(zfg_compile(&g, NULL, &plan) == ZFG_ERR_ARG);
    assert(zfg_compile(&g, &w, NULL) == ZFG_ERR_ARG);
    memset(&g, 0, sizeof g);
    zfg_pass_desc p = {0};
    assert(zfg_add_pass(&g, &p) == ZFG_ERR_STATE);
    assert(zfg_compile(&g, &w, &plan) == ZFG_ERR_STATE);
    assert(strcmp(zfg_status_name(ZFG_OK), "ok") == 0);
}
static void test_full_and_alias_guards(void)
{
    fixture f;
    scene(&f);
    f.plan.pass_capacity = 1;
    assert(zfg_compile(&f.g, &f.w, &f.plan) == ZFG_ERR_FULL && f.plan.pass_count == 0 &&
        f.plan.barrier_count == 0 && f.plan.digest == 0);
    bind_plan(&f);
    f.plan.barrier_capacity = 0;
    assert(zfg_compile(&f.g, &f.w, &f.plan) == ZFG_ERR_FULL && f.plan.pass_count == 0);
    bind_plan(&f);
    f.plan.semaphore_capacity = 0;
    assert(zfg_compile(&f.g, &f.w, &f.plan) == ZFG_ERR_FULL && f.plan.pass_count == 0);
    bind_plan(&f);
    f.plan.allocation_capacity = 0;
    assert(zfg_compile(&f.g, &f.w, &f.plan) == ZFG_ERR_FULL && f.plan.pass_count == 0);
    bind_plan(&f);
    zfg_resource before[R];
    memcpy(before, f.r, sizeof before);
    f.plan.passes = (zfg_scheduled_pass *)(void *)f.r;
    assert(zfg_compile(&f.g, &f.w, &f.plan) == ZFG_ERR_ARG);
    assert(memcmp(before, f.r, sizeof before) == 0);
    bind_plan(&f);
    f.plan.pass_capacity = SIZE_MAX;
    assert(zfg_compile(&f.g, &f.w, &f.plan) == ZFG_ERR_ARG);
    bind_plan(&f);
    f.w.bytes = 0;
    assert(zfg_compile(&f.g, &f.w, &f.plan) == ZFG_ERR_ARG);
    f.w = (zfg_workspace){ f.bytes + 1, sizeof f.bytes - 1 };
    assert(zfg_compile(&f.g, &f.w, &f.plan) == ZFG_ERR_ARG);
    zfg_graph bad;
    assert(zfg_init(&bad, f.r, 2, (zfg_pass *)(void *)f.r, 2, f.u, 2, f.d, 2) == ZFG_ERR_ARG);
}
static void test_declaration_full(void)
{
    fixture f;
    memset(&f, 0, sizeof f);
    OK(zfg_init(&f.g, f.r, 1, f.p, 1, NULL, 0, f.d, 1));
    resource(&f, 0, 64);
    pass(&f, 0, ZFG_GRAPHICS, 0);
    zfg_usage u = { 0, 0, ZFG_WRITE, ZFG_LAYOUT_GENERAL, ZFG_ACCESS_SHADER_WRITE };
    assert(zfg_add_usage(&f.g, &u) == ZFG_ERR_FULL && f.g.usage_count == 0);
    OK(zfg_init(&f.g, f.r, 1, f.p, 2, f.u, 1, NULL, 0));
    resource(&f, 0, 64);
    pass(&f, 0, ZFG_GRAPHICS, 0);
    pass(&f, 1, ZFG_GRAPHICS, 0);
    OK(zfg_add_usage(&f.g, &u));
    u.pass_id = 1;
    u.type = ZFG_READ;
    u.layout = ZFG_LAYOUT_SHADER_READ;
    u.access = ZFG_ACCESS_SHADER_READ;
    assert(zfg_add_usage(&f.g, &u) == ZFG_ERR_FULL && f.g.usage_count == 1 &&
        f.g.dependency_count == 0);
    zfg_resource_desc bad = { .id = 0, .size = 64, .alignment = 3, .transient = 1 };
    assert(zfg_add_resource(&f.g, &bad) == ZFG_ERR_ARG);
}
static void test_overflow_and_unwritten(void)
{
    fixture f;
    open_fixture(&f);
    zfg_resource_desc huge = { .id = 0, .size = UINT64_MAX, .alignment = 16, .transient = 1 };
    zfg_resource_desc small = { .id = 1, .size = 16, .alignment = 16, .transient = 1 };
    OK(zfg_add_resource(&f.g, &huge));
    OK(zfg_add_resource(&f.g, &small));
    pass(&f, 0, ZFG_GRAPHICS, ZFG_PASS_SIDE_EFFECT);
    pass(&f, 1, ZFG_GRAPHICS, ZFG_PASS_SIDE_EFFECT);
    use(&f, 0, 0, ZFG_WRITE, ZFG_LAYOUT_GENERAL, ZFG_ACCESS_SHADER_WRITE);
    use(&f, 1, 1, ZFG_WRITE, ZFG_LAYOUT_GENERAL, ZFG_ACCESS_SHADER_WRITE);
    assert(zfg_compile(&f.g, &f.w, &f.plan) == ZFG_ERR_OVERFLOW && f.plan.digest == 0);
    open_fixture(&f);
    resource(&f, 0, 64);
    pass(&f, 0, ZFG_GRAPHICS, ZFG_PASS_SIDE_EFFECT);
    use(&f, 0, 0, ZFG_READ, ZFG_LAYOUT_SHADER_READ, ZFG_ACCESS_SHADER_READ);
    assert(zfg_compile(&f.g, &f.w, &f.plan) == ZFG_ERR_UNWRITTEN);
}
static void check_transfer(fixture *f)
{
    assert(f->plan.semaphore_count == 1 && f->s[0].signal_pass == 1 && f->s[0].wait_pass == 2 &&
        f->s[0].signal_queue == ZFG_GRAPHICS && f->s[0].wait_queue == ZFG_TRANSFER);
    zfg_barrier *b = barrier_at(f, 2, 0);
    assert(b && b->old_layout == ZFG_LAYOUT_GENERAL && b->new_layout == ZFG_LAYOUT_TRANSFER_SRC &&
        b->src_access == ZFG_ACCESS_SHADER_WRITE && b->dst_access == ZFG_ACCESS_TRANSFER_READ);
}
static void test_initial_and_discard(void)
{
    fixture f;
    open_fixture(&f);
    zfg_resource_desc imported = { .id = 0, .size = 64, .alignment = 64,
        .initial_layout = ZFG_LAYOUT_GENERAL, .initial_access = ZFG_ACCESS_SHADER_WRITE,
        .external = 1 };
    OK(zfg_add_resource(&f.g, &imported));
    pass(&f, 0, ZFG_GRAPHICS, 0);
    pass(&f, 1, ZFG_GRAPHICS, 0);
    pass(&f, 2, ZFG_TRANSFER, ZFG_PASS_SIDE_EFFECT);
    use(&f, 0, 0, ZFG_WRITE, ZFG_LAYOUT_GENERAL, ZFG_ACCESS_SHADER_WRITE);
    use(&f, 1, 0, ZFG_DISCARD, ZFG_LAYOUT_GENERAL, ZFG_ACCESS_SHADER_WRITE);
    use(&f, 2, 0, ZFG_READ, ZFG_LAYOUT_TRANSFER_SRC, ZFG_ACCESS_TRANSFER_READ);
    OK(zfg_compile(&f.g, &f.w, &f.plan));
    check_transfer(&f);
    zfg_barrier *b = barrier_at(&f, 0, 0);
    assert(b && b->old_layout == ZFG_LAYOUT_GENERAL && b->new_layout == ZFG_LAYOUT_GENERAL &&
        b->src_access == ZFG_ACCESS_SHADER_WRITE && b->flags == ZFG_BARRIER_INITIAL);
    b = barrier_at(&f, 1, 0);
    assert(b && b->old_layout == ZFG_LAYOUT_UNDEFINED &&
        b->flags == ZFG_BARRIER_DISCARD && b->src_access == ZFG_ACCESS_SHADER_WRITE);
}
static void test_dependency_wait(void)
{
    fixture f;
    open_fixture(&f);
    pass(&f, 0, ZFG_GRAPHICS, 0);
    pass(&f, 1, ZFG_ASYNC_COMPUTE, ZFG_PASS_SIDE_EFFECT);
    OK(zfg_add_dependency(&f.g, 0, 1));
    OK(zfg_compile(&f.g, &f.w, &f.plan));
    assert(f.plan.pass_count == 2 && f.plan.semaphore_count == 1);
    assert(f.sp[0].wait_count == 0 && f.sp[1].first_wait == 0 && f.sp[1].wait_count == 1);
    assert(f.s[0].signal_pass == 0 && f.s[0].wait_pass == 1 && f.s[0].value == 1 &&
        f.s[0].signal_queue == ZFG_GRAPHICS && f.s[0].wait_queue == ZFG_ASYNC_COMPUTE &&
        f.s[0].resource_id == ZFG_NIL && f.s[0].previous_resource == ZFG_NIL);

    zfg_resource_desc imported = { .id = 0, .size = 64, .alignment = 64,
        .initial_layout = ZFG_LAYOUT_SHADER_READ, .initial_access = ZFG_ACCESS_SHADER_READ,
        .external = 1 };
    OK(zfg_add_resource(&f.g, &imported));
    use(&f, 0, 0, ZFG_READ, ZFG_LAYOUT_SHADER_READ, ZFG_ACCESS_SHADER_READ);
    use(&f, 1, 0, ZFG_READ, ZFG_LAYOUT_SHADER_READ, ZFG_ACCESS_SHADER_READ);
    OK(zfg_compile(&f.g, &f.w, &f.plan));
    assert(f.plan.semaphore_count == 1 && f.s[0].resource_id == 0);
    zfg_barrier *b = barrier_at(&f, 1, 0);
    assert(b && b->src_queue == ZFG_GRAPHICS && b->dst_queue == ZFG_ASYNC_COMPUTE);
}
int main(void)
{
    test_dependency_wait();
    test_scene(); test_cycle(); test_empty_and_null(); test_full_and_alias_guards();
    test_declaration_full(); test_overflow_and_unwritten(); test_initial_and_discard();
    puts("zframegraph: all tests passed");
    return 0;
}
