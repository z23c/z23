/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "zgpu/zgpu.h"
#include "graph_backend.h"

#include <assert.h>
#include <float.h>
#include <math.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

static void negotiation(void)
{
    struct zgpu_caps devices[] = {
        {.backend = ZGPU_BACKEND_GL, .vendor = ZGPU_VENDOR_INTEL,
         .vram_bytes = 1024, .available = true, .supports_compute = true,
         .hardware_qualified = true},
        {.backend = ZGPU_BACKEND_VULKAN, .vendor = ZGPU_VENDOR_NVIDIA,
         .vram_bytes = 8192, .available = true, .supports_compute = true,
         .supports_f16 = true},
        {.backend = ZGPU_BACKEND_CUDA, .vram_bytes = 16384, .supports_compute = true}
    };
    struct zgpu_caps best;
    struct zgpu_requirements req = {.supports_compute = true, .allow_cpu_fallback = true};
    assert(zgpu_select_best_device(devices, 3, &req, &best));
    assert(best.backend == ZGPU_BACKEND_VULKAN && !best.hardware_qualified);
    req.require_qualified = true;
    assert(zgpu_select_best_device(devices, 3, &req, &best));
    assert(best.backend == ZGPU_BACKEND_GL && best.hardware_qualified);
    devices[0].available = false;
    assert(zgpu_select_best_device(devices, 3, &req, &best));
    assert(best.backend == ZGPU_BACKEND_CPU_REF && !best.hardware_qualified);
    req.min_vram_bytes = 1;
    assert(!zgpu_select_best_device(devices, 3, &req, &best));
    req.min_vram_bytes = 0;
    req.allow_cpu_fallback = false;
    assert(!zgpu_select_best_device(devices, 3, &req, &best));
}

static void arena_and_epoch(void)
{
    alignas(128) unsigned char storage[257];
    struct zgpu_slot slots[4];
    struct zgpu_device d;
    assert(!zgpu_device_init_cpu(&d, storage, sizeof(storage), 258, slots, 4));
    assert(zgpu_device_init_cpu(&d, storage + 1, 256, 255, slots, 4));
    assert(!zgpu_alloc(&d, 64, 8, true));
    assert(!zgpu_alloc(&d, 64, 48, true));
    zgpu_buf_t a = zgpu_alloc(&d, 64, 64, true);
    assert(a && zgpu_map(&d, a) == storage + 64);
    memset(zgpu_map(&d, a), 0x5a, 64);
    zgpu_buf_t b = zgpu_alloc(&d, 128, 64, false);
    assert(b && !zgpu_map(&d, b));
    assert(!zgpu_alloc(&d, 64, 16, true));
    assert(d.used_bytes == 192 && storage[127] == 0x5a);
    assert(zgpu_free(&d, a) && zgpu_free(&d, b));
    assert(!zgpu_free(&d, a) && d.used_bytes == 0);
    zgpu_buf_t c = zgpu_alloc(&d, 240, 16, true);
    assert(c && c != a && d.used_bytes == 240);
    assert(!zgpu_map(&d, a) && zgpu_map(&d, c) == storage + 16);
    assert(zgpu_device_mark_lost(&d) && d.state == ZGPU_DEVICE_LOST);
    assert(!zgpu_map(&d, c) && !zgpu_alloc(&d, 1, 16, true));
    assert(!zgpu_dispatch_saxpy_f32(&d, c, b, 1, 1));
    assert(zgpu_device_recover(&d) && d.epoch == 2 && d.used_bytes == 0);
    assert(!zgpu_device_recover(&d));
    zgpu_buf_t fresh = zgpu_alloc(&d, 64, 64, true);
    assert(fresh && fresh != a);
    assert(!zgpu_free(&d, a));
    assert(!zgpu_map(&d, c));
}

static bool capture(void *context, const struct zgpu_job *job)
{
    struct zgpu_job *observed = context;
    *observed = *job;
    return true;
}

static bool reject_recovery(void *context)
{
    (void)context;
    return false;
}

static void backend_and_json(void)
{
    static const struct zgpu_backend_ops ops = {.dispatch = capture, .recover = reject_recovery};
    struct zgpu_job observed = {0};
    struct zgpu_caps caps = {
        .backend = ZGPU_BACKEND_METAL, .vendor = ZGPU_VENDOR_APPLE,
        .device_name = "Name\303\251\"\\\n\001\377", .available = true,
        .supports_compute = true, .vram_bytes = 1024, .max_buffer_bytes = 64
    };
    struct zgpu_slot slots[3];
    struct zgpu_device d;
    assert(zgpu_device_init_backend(&d, &caps, &ops, &observed, 256, slots, 3));
    assert(!zgpu_alloc(&d, 65, 16, false));
    assert(!zgpu_alloc(&d, 64, 16, true));
    zgpu_buf_t a = zgpu_alloc(&d, 64, 16, false);
    zgpu_buf_t b = zgpu_alloc(&d, 64, 16, false);
    assert(a && b && zgpu_dispatch_saxpy_f32(&d, b, a, 16, 2));
    assert(observed.operation == ZGPU_OP_SAXPY && observed.n == 16 &&
           observed.dst == 64 && observed.a == 0 && observed.parameter == 2);
    char json[1024];
    assert(zgpu_caps_json(&d, json, sizeof(json)));
    assert(strstr(json, "\"device_name\":\"Name\303\251\\\"\\\\\\u000a\\u0001\\u00ff\""));
    assert(strstr(json, "\"available\":true,\"hardware_qualified\":false"));
    assert(strstr(json, "\"epoch\":1,\"vram_budget_bytes\":256,\"used_bytes\":128"));
    size_t len = strlen(json);
    assert(zgpu_caps_json(&d, json, len + 1));
    assert(!zgpu_caps_json(&d, json, len) && json[0] == '\0');
    assert(zgpu_device_mark_lost(&d) && !zgpu_device_recover(&d));
    assert(d.state == ZGPU_DEVICE_FAILED && !zgpu_map(&d, b));
}

static void compare(const float *expected, const float *actual, size_t n, float tol)
{
    struct zgpu_verify_report report;
    assert(zgpu_verify_f32(expected, actual, n, tol, 0, &report));
    assert(report.mismatch_count == 0 && report.first_mismatch_idx == SIZE_MAX);
}

static void comparator(void)
{
    struct zgpu_verify_report report;
    const float ref[] = {2, 4, 0, 8};
    const float got[] = {2, 5, 1, 8};
    assert(!zgpu_verify_f32(ref, got, 4, 0, 0.1f, &report));
    assert(report.mismatch_count == 2 && report.first_mismatch_idx == 1);
    assert(report.max_abs_err == 1 && isinf(report.max_rel_err));
    assert(zgpu_verify_f32(ref, got, 4, 1, 0, &report));
    const float nonfinite[] = {NAN, INFINITY};
    assert(!zgpu_verify_f32(nonfinite, nonfinite, 2, 1, 1, &report));
    assert(report.mismatch_count == 2 && report.first_mismatch_idx == 0);
    assert(!zgpu_verify_f32(ref, got, 4, INFINITY, 0, &report));
}

static void vectors_and_normalization(void)
{
    alignas(16) float arena[24];
    struct zgpu_slot slots[3];
    struct zgpu_device d;
    assert(zgpu_device_init_cpu(&d, arena, sizeof(arena), sizeof(arena), slots, 3));
    zgpu_buf_t a = zgpu_alloc(&d, 8 * sizeof(float), 16, true);
    zgpu_buf_t b = zgpu_alloc(&d, 8 * sizeof(float), 16, true);
    zgpu_buf_t dst = zgpu_alloc(&d, 8 * sizeof(float), 16, true);
    float *x = zgpu_map(&d, a), *y = zgpu_map(&d, b), *out = zgpu_map(&d, dst);
    assert(x && y && out);
    memcpy(x, (float[]){1, 3, 1, 3, 7, 7, 7, 7}, 8 * sizeof(float));
    memcpy(y, (float[]){8, 7, 6, 5, 4, 3, 2, 1}, 8 * sizeof(float));
    assert(zgpu_dispatch_vec_add_f32(&d, dst, a, b, 8));
    compare((float[]){9, 10, 7, 8, 11, 10, 9, 8}, out, 8, 0);
    assert(zgpu_dispatch_saxpy_f32(&d, b, a, 8, 2));
    const float saxpy[] = {10, 13, 8, 11, 18, 17, 16, 15};
    compare(saxpy, y, 8, 0);
    assert(zgpu_dispatch_layernorm_f32(&d, dst, a, 2, 4, 0.000001f));
    const float normalized[] = {-1, 1, -1, 1, 0, 0, 0, 0};
    compare(normalized, out, 8, 0.000001f);
    assert(!zgpu_dispatch_vec_add_f32(&d, dst, a, b, 9));
    assert(!zgpu_dispatch_vec_add_f32(&d, a, a, b, 8));
    assert(!zgpu_dispatch_saxpy_f32(&d, b, a, 8, INFINITY));
    assert(!zgpu_dispatch_particle_step_f32(&d, b, a, SIZE_MAX, 1));
    x[7] = INFINITY;
    assert(!zgpu_dispatch_vec_add_f32(&d, dst, a, b, 8));
    assert(!zgpu_dispatch_layernorm_f32(&d, dst, a, 2, 4, 1));
    compare(normalized, out, 8, 0.000001f);
    x[7] = FLT_MAX;
    assert(!zgpu_dispatch_saxpy_f32(&d, b, a, 8, 2));
    compare(saxpy, y, 8, 0);
}

static double elapsed(clock_t start, clock_t end)
{
    assert(start != (clock_t)-1 && end != (clock_t)-1 && end >= start);
    return (double)(end - start) / CLOCKS_PER_SEC;
}

enum { SIDE = 64, SQUARE = SIDE * SIDE, GEMM_RUNS = 32 };

static void gemm(void)
{
    alignas(16) static float arena[3 * SQUARE];
    static float expected[SQUARE];
    struct zgpu_slot slots[3];
    struct zgpu_device d;
    assert(zgpu_device_init_cpu(&d, arena, sizeof(arena), sizeof(arena), slots, 3));
    zgpu_buf_t a = zgpu_alloc(&d, SQUARE * sizeof(float), 16, true);
    zgpu_buf_t b = zgpu_alloc(&d, SQUARE * sizeof(float), 16, true);
    zgpu_buf_t c = zgpu_alloc(&d, SQUARE * sizeof(float), 16, true);
    float *left = zgpu_map(&d, a), *right = zgpu_map(&d, b), *out = zgpu_map(&d, c);
    assert(left && right && out);
    for (size_t i = 0; i < SQUARE; ++i) {
        left[i] = (float)((int)(i % 11) - 5);
        right[i] = (float)((int)(i % 7) - 3);
        out[i] = expected[i] = 1;
    }
    for (size_t i = 0; i < SIDE; ++i) {
        for (size_t j = 0; j < SIDE; ++j) {
            for (size_t k = 0; k < SIDE; ++k)
                expected[i * SIDE + j] += GEMM_RUNS * left[i * SIDE + k] * right[k * SIDE + j];
        }
    }
    clock_t start = clock();
    for (unsigned run = 0; run < GEMM_RUNS; ++run)
        assert(zgpu_dispatch_gemm_f32(&d, c, a, b, SIDE, SIDE, SIDE));
    double seconds = elapsed(start, clock());
    compare(expected, out, SQUARE, 0);
    assert(!zgpu_dispatch_gemm_f32(&d, c, a, b, 2, 2, SIZE_MAX / 3));
    assert(!zgpu_dispatch_gemm_f32(&d, a, a, b, SIDE, SIDE, SIDE));
    right[SQUARE - 1] = NAN;
    assert(!zgpu_dispatch_gemm_f32(&d, c, a, b, SIDE, SIDE, SIDE));
    compare(expected, out, SQUARE, 0);
    double gflops = seconds > 0 ? 2.0 * SQUARE * SIDE * GEMM_RUNS / seconds / 1e9 : 0;
    assert(fprintf(stderr, "64x64x64 GEMM: %.3f ms/dispatch, %.3f GFLOP/s (%d runs)\n",
                  seconds * 1000 / GEMM_RUNS, gflops, GEMM_RUNS) > 0);
}

enum { PARTICLES = 100000, COMPONENTS = 3 * PARTICLES, PARTICLE_RUNS = 16 };

static void particles(void)
{
    alignas(16) static float arena[2 * COMPONENTS];
    static float expected[COMPONENTS];
    struct zgpu_slot slots[2];
    struct zgpu_device d;
    assert(zgpu_device_init_cpu(&d, arena, sizeof(arena), sizeof(arena), slots, 2));
    zgpu_buf_t p = zgpu_alloc(&d, COMPONENTS * sizeof(float), 16, true);
    zgpu_buf_t v = zgpu_alloc(&d, COMPONENTS * sizeof(float), 16, true);
    float *pos = zgpu_map(&d, p), *vel = zgpu_map(&d, v);
    assert(pos && vel);
    for (size_t i = 0; i < COMPONENTS; ++i) {
        pos[i] = (float)(i % 17);
        vel[i] = (float)((int)(i % 13) - 6);
        expected[i] = pos[i] + PARTICLE_RUNS * 0.125f * vel[i];
    }
    clock_t start = clock();
    for (unsigned run = 0; run < PARTICLE_RUNS; ++run)
        assert(zgpu_dispatch_particle_step_f32(&d, p, v, PARTICLES, 0.125f));
    double seconds = elapsed(start, clock());
    compare(expected, pos, COMPONENTS, 0);
    vel[COMPONENTS - 1] = INFINITY;
    assert(!zgpu_dispatch_particle_step_f32(&d, p, v, PARTICLES, 0.125f));
    compare(expected, pos, COMPONENTS, 0);
    assert(fprintf(stderr, "100,000 particles: %.3f ms/dispatch (%d runs)\n",
                  seconds * 1000 / PARTICLE_RUNS, PARTICLE_RUNS) > 0);
}

static void governor(void)
{
    struct zgpu_governor g = {0};
    for (unsigned i = 0; i < 2; ++i)
        assert(zgpu_governor_update(&g, 18100, 16000, 70000, 80, false) == ZGPU_QUALITY_ULTRA);
    assert(zgpu_governor_update(&g, 18100, 16000, 70000, 80, false) == ZGPU_QUALITY_HIGH);
    assert(zgpu_governor_update(&g, 8000, 16000, 80000, 80, true) == ZGPU_QUALITY_LOW);
    assert(zgpu_governor_update(&g, 8000, 16000, 90000, 80, true) == ZGPU_QUALITY_POWER_SAVE);
    for (unsigned i = 0; i < 7; ++i)
        assert(zgpu_governor_update(&g, 8000, 16000, 70000, 80, true) == ZGPU_QUALITY_POWER_SAVE);
    assert(zgpu_governor_update(&g, 8000, 16000, 70000, 80, true) == ZGPU_QUALITY_LOW);
    assert(zgpu_governor_update(&g, 8000, 16000, 70000, 10, false) == ZGPU_QUALITY_POWER_SAVE);
    for (unsigned i = 0; i < 10; ++i)
        assert(zgpu_governor_update(&g, 8000, 16000, 70000, 28, false) == ZGPU_QUALITY_POWER_SAVE);
}

static void check_ranges(const struct zgpu_plan *p)
{
    const unsigned first[] = {0, 1, 1, 2, 3, 4}, last[] = {3, 3, 2, 3, 4, 5};
    assert(p->life[DEBUG_VIEW].first_pass == ZGPU_MAX_PASSES);
    assert(p->life[OUTPUT].offset == SIZE_MAX && p->life[DEBUG_VIEW].offset == SIZE_MAX);
    for (unsigned i = 0; i < OUTPUT; ++i) {
        struct zgpu_lifetime a = p->life[i];
        assert(a.first_pass == first[i] && a.last_pass == last[i]);
        assert(a.offset % deferred.resources[i].alignment == 0);
        assert(a.offset <= p->aliased_bytes - deferred.resources[i].bytes);
        for (unsigned j = 0; j < i; ++j) {
            struct zgpu_lifetime b = p->life[j];
            assert(a.first_pass > b.last_pass || b.first_pass > a.last_pass ||
                   a.offset + deferred.resources[i].bytes <= b.offset ||
                   b.offset + deferred.resources[j].bytes <= a.offset);
        }
    }
    assert(p->unaliased_bytes == (42u << 20) && p->aliased_bytes == (26u << 20));
    assert(p->savings_pct >= 35 && p->savings_pct == 1600.0 / 42);
}

static void check_barriers(const struct zgpu_barrier *b)
{
    /* Check transition boundaries and both visibility scopes. */
    assert(b[3].resource_id == DEPTH && b[3].before_pass == 2 &&
           b[3].old_layout == ZGPU_STATE_DEPTH_WRITE && b[3].new_layout == ZGPU_STATE_SHADER_READ);
    assert(b[6].resource_id == MATERIAL && b[6].before_pass == 3 &&
           b[6].old_layout == ZGPU_STATE_COLOR_ATTACHMENT && b[6].new_layout == ZGPU_STATE_SHADER_READ);
    assert(b[6].src_stage == ZGPU_STAGE_COLOR && b[6].dst_stage == ZGPU_STAGE_COMPUTE &&
           b[6].src_access == ZGPU_ACCESS_COLOR_WRITE && b[6].dst_access == ZGPU_ACCESS_SHADER_READ);
    assert(b[10].resource_id == FOG && b[10].alias_mask == 7);
    assert(b[13].resource_id == OUTPUT && b[13].before_pass == 6 &&
           b[13].old_layout == ZGPU_STATE_SHADER_WRITE && b[13].new_layout == ZGPU_STATE_PRESENT);
}

static void graph_frame(void)
{
    struct zgpu_plan p;
    assert(zgpu_graph_compile(&deferred, &p) && p.count == 6 && p.barrier_count == 14);
    for (unsigned i = 0; i < p.count; ++i) assert(p.order[i] == i);
    check_ranges(&p);
    struct zgpu_barrier *b = p.barriers;
    check_barriers(b);
    uint8_t digest[32];
    memcpy(digest, p.digest, sizeof digest);
    assert(zgpu_graph_exec_cpu_ref(&deferred, &p));
    b[6].dst_access = 0;
    assert(!zgpu_graph_exec_cpu_ref(&deferred, &p));
    assert(zgpu_graph_compile(&deferred, &p) && !memcmp(digest, p.digest, sizeof digest));
    assert(zgpu_graph_exec_cpu_ref(&deferred, &p));
    p.life[LIGHT].offset = 0;
    assert(!zgpu_graph_exec_cpu_ref(&deferred, &p));
}

static void graph_edges(void)
{
    struct zgpu_graph g = {0};
    struct zgpu_plan p;
    static const uint8_t empty[] = {
        0xdd,0x65,0x13,0x2c,0x50,0xb1,0xb0,0xb6,0xd6,0xf2,0xee,0x36,0x8e,0xf4,0xb1,0x44,
        0x6a,0xb4,0xb0,0x6e,0x9c,0xd5,0xd9,0x76,0x9b,0xf4,0x15,0x01,0x96,0xf1,0x9e,0x58
    };
    assert(zgpu_graph_compile(&g, &p) && !memcmp(empty, p.digest, sizeof empty));
    g.resource_count = 3;
    g.pass_count = 2;
    g.resources[0] = (struct zgpu_resource){.bytes = 17, .alignment = 16};
    g.resources[1] = (struct zgpu_resource){.bytes = 32, .alignment = 32, .imported = true};
    g.resources[2] = (struct zgpu_resource){.bytes = 17, .alignment = 16, .imported = true,
                                           .initial = ZGPU_STATE_TRANSFER_SRC};
    g.passes[0] = (struct zgpu_pass){ZGPU_PASS_COMPUTE, {ZGPU_STATE_SHADER_READ, ZGPU_STATE_SHADER_WRITE}};
    g.passes[1] = (struct zgpu_pass){ZGPU_PASS_TRANSFER, {ZGPU_STATE_TRANSFER_DST, 0, ZGPU_STATE_TRANSFER_SRC}};
    assert(zgpu_graph_compile(&g, &p) && p.order[0] == 1 && p.order[1] == 0);
    assert(p.barrier_count == 1 && p.barriers[0].src_stage == ZGPU_STAGE_TRANSFER);
    assert(zgpu_graph_exec_cpu_ref(&g, &p));
    g.passes[1].use[1] = ZGPU_STATE_TRANSFER_SRC;
    assert(!zgpu_graph_compile(&g, &p) && !p.valid && !p.count && !p.barrier_count);
    g.resources[1].imported = false;
    assert(!zgpu_graph_compile(&g, &p));
    g.passes[1].use[1] = 0;
    assert(zgpu_graph_compile(&g, &p) && p.count == 0);
    g.resources[0].alignment = 3;
    assert(!zgpu_graph_compile(&g, &p));
}

int main(void)
{
    negotiation();
    arena_and_epoch();
    backend_and_json();
    comparator();
    vectors_and_normalization();
    gemm();
    particles();
    governor();
    graph_frame();
    graph_edges();
    graph_backend();
    return puts("zgpu tests: ok") < 0 || fflush(stdout) != 0;
}
