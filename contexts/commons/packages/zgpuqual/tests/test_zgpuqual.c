/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zgpuqual/zgpuqual.h"
#include <inttypes.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

static zg_sim sim;
static unsigned failures;
static void check(bool ok, const char *what) {
  if (!ok) {
    fprintf(stderr, "FAIL %s\n", what);
    failures++;
  }
}
static void benchmark(void) {
  struct timespec a, b;
  zg_seed(&sim.state, 3);
  if (!timespec_get(&a, TIME_UTC)) {
    check(false, "start clock");
    return;
  }
  for (unsigned i = 0; i < ZG_STEPS; i++)
    zg_step(&sim, 3, false);
  if (!timespec_get(&b, TIME_UTC)) {
    check(false, "end clock");
    return;
  }
  double ms = (b.tv_sec - a.tv_sec) * 1000.0 + (b.tv_nsec - a.tv_nsec) / 1e6;
  uint64_t h = zg_digest(&sim.state);
  check(ms > 0, "positive wall time");
  printf(
      "%d particles x %d steps %.6f ms %.2f particles/sec FNV-1a-64 %016" PRIx64
      "\n",
      ZG_PARTICLES, ZG_STEPS, ms,
      ms > 0 ? 1000.0 * ZG_STEPS * ZG_PARTICLES / ms : 0, h);
  check(h == ZG_GOLDEN, "3D contiguous golden");
  zg_seed(&sim.state, 3);
  for (int i = 0; i < 10; i++)
    zg_step(&sim, 3, true);
  check(zg_digest(&sim.state) == ZG_GOLDEN, "3D scalar golden");
  for (int scalar = 0; scalar < 2; scalar++) {
    zg_seed(&sim.state, 2);
    for (int i = 0; i < 10; i++)
      zg_step(&sim, 2, scalar);
    check(zg_digest(&sim.state) == UINT64_C(0xbaaefe9ee4d8b948), "2D golden");
  }
}
static void graph(void) {
  zg_pass p[] = {{2, 2, 1}, {4, 1, 2}, {0, 0, 1}};
  zg_plan plan;
  check(zg_schedule(p, 3, &plan) && plan.order[0] == 2 && plan.order[1] == 1 &&
            plan.order[2] == 0,
        "topological order");
  check(plan.count == 3 && plan.barriers[0].write_read == 1 &&
            plan.barriers[1].read_write == 1 &&
            plan.barriers[1].write_read == 2 &&
            plan.barriers[2].write_write == 1,
        "hazards");
  p[2].dependencies = 1;
  check(!zg_schedule(p, 3, &plan) && !plan.count, "cycle");
  p[2].dependencies = 8;
  check(!zg_schedule(p, 3, &plan), "missing dependency");
}
static void budget(void) {
  zg_device d = {.type = ZG_DISCRETE, .ceiling = 100};
  check(zg_fit(&d, 320) == 50 && d.used == 80, "half resolution");
  check(!zg_fit(&d, 321) && !zg_reserve(&d, UINT64_MAX) && d.used == 80,
        "atomic refusal");
  check(zg_reserve(&d, 20) && !zg_reserve(&d, 1) && d.peak == 100,
        "hard ceiling");
  zg_lose(&d);
  check(d.lost && !d.used && !zg_reserve(&d, 101) && d.lost,
        "lost and oversized");
  check(zg_reserve(&d, 100) && !d.lost && d.recoveries == 1 &&
            d.type == ZG_DISCRETE,
        "recovery");
}
static void governor(void) {
  zg_quality q = {.scale = 1};
  for (int i = 0; i < 120; i++)
    zg_adjust(&q, 8 + 12 * q.scale, 40, 95);
  double steady = q.scale;
  check(q.average_ms >= 15.5 && q.average_ms <= 17.17 && steady < 1,
        "frame convergence");
  for (int i = 0; i < 120; i++)
    zg_adjust(&q, 8 + 12 * q.scale, 40, 95);
  check(q.scale == steady, "steady quality");
  for (int i = 0; i < 50; i++)
    zg_adjust(&q, 10, 90, 95);
  check(q.scale <= 0.501 && q.lod == 1 && q.substeps == 1, "thermal cap");
  for (int i = 0; i < 400; i++)
    zg_adjust(&q, 10, 40, 95);
  check(q.scale > 0.99 && q.lod == 3, "recovery ramp");
  for (int i = 0; i < 50; i++)
    zg_adjust(&q, 10, 40, 15);
  check(q.scale <= 0.751 && q.scale >= 0.749 && q.substeps == 2, "battery cap");
}
typedef struct {
  unsigned opens, closes, calls;
  bool reject, lose, fail, corrupt, repeat_loss;
} fixture;
static zg_state uploaded;

static bool init(void *ctx, const zg_state *snapshot) {
  fixture *f = ctx;
  f->opens++;
  if (f->reject)
    return false;
  if (f->opens > 1)
    check(zg_state_equal(snapshot, &uploaded), "restored snapshot");
  uploaded = *snapshot;
  return true;
}
static void shutdown(void *ctx) {
  fixture *f = ctx;
  f->closes++;
}
static zg_dispatch_status step(void *ctx, zg_state *state) {
  fixture *f = ctx;
  f->calls++;
  if (f->calls == 6 && f->lose) {
    uploaded = *state;
    memset(state, 0xff, sizeof(*state));
    return ZG_DEVICE_LOST;
  }
  if (f->calls == 7 && f->repeat_loss)
    return ZG_DEVICE_LOST;
  if (f->calls == 4 && f->fail)
    return ZG_FAILED;
  if (f->calls == 7 && f->lose)
    check(zg_state_equal(state, &uploaded), "retry upload");
  for (unsigned i = 0; i < ZG_VALUES; i++) {
    int v = state->v[i] + state->a[i];
    state->v[i] = v < -512 ? -512 : v > 512 ? 512 : v;
    state->x[i] = (state->x[i] + (uint32_t)state->v[i]) % 65536u;
  }
  if (f->corrupt && f->calls == ZG_STEPS)
    state->a[0]++;
  return ZG_OK;
}
static void evidence(const zg_result *r, const char *backend, bool verified) {
  char buf[768];
  check(zgpuqual_report_json(r, buf, sizeof(buf)) && strstr(buf, backend) &&
            strstr(buf, verified ? "\"hardware_verified\":true"
                                 : "\"hardware_verified\":false"),
        "JSON evidence");
  check(!zgpuqual_report_json(r, buf, 5), "truncation");
}
static const uint64_t limit = sizeof(zg_state);
static void qualification(zgpuqual_backend_ops ops) {
  zg_result r;
  fixture f = {0};
  ops.ctx = &f;
  check(zg_run(&sim, &r, 8u << 20) && r.digest == ZG_GOLDEN && !r.device.peak &&
            !r.dispatches,
        "CPU golden");
  evidence(&r, "\"backend\":\"cpu_scalar_simd\"", false);
  check(zg_run_with_backend(&sim, &r, limit - 1, &ops) && !f.opens &&
            !r.device.peak,
        "budget fallback");
  check(zg_run_with_backend(&sim, &r, limit, &ops) && f.opens == 1 &&
            f.closes == 1 && f.calls == ZG_STEPS && r.device.vendor == 123 &&
            r.dispatches == ZG_STEPS && !r.device.recoveries,
        "injected parity");
  evidence(&r, "\"backend\":\"injected\"", false);
}
static void recovery(zgpuqual_backend_ops ops) {
  zg_result r;
  fixture f = {.lose = true};
  ops.ctx = &f;
  ops.is_physical_hardware = true;
  check(zg_run_with_backend(&sim, &r, limit, &ops) && f.opens == 2 &&
            f.closes == 2 && f.calls == ZG_STEPS + 1 &&
            r.dispatches == ZG_STEPS && r.digest == ZG_GOLDEN &&
            r.device.recoveries == 1 && r.device.peak == limit &&
            !r.device.used,
        "loss and retry");
  evidence(&r, "\"recoveries\":1", true);
}
static void repeated_loss(zgpuqual_backend_ops ops) {
  fixture f = {.lose = true, .repeat_loss = true};
  zg_result r;
  ops.ctx = &f;
  ops.is_physical_hardware = true;
  check(!zg_run_with_backend(&sim, &r, limit, &ops) && r.device.lost &&
            !r.device.used && f.opens == 2 && f.closes == 2 &&
            r.dispatches == 5,
        "second loss stops retry");
  evidence(&r, "\"dispatch_failed\":true", false);
}
static void rejection(zgpuqual_backend_ops ops) {
  zg_result r;
  fixture f = {.reject = true};
  ops.ctx = &f;
  ops.is_physical_hardware = true;
  check(zg_run_with_backend(&sim, &r, limit, &ops) && f.opens == 1 &&
            !f.calls && !f.closes && r.device.type == ZG_CPU &&
            r.digest == ZG_GOLDEN,
        "init fallback");
  evidence(&r, "\"backend\":\"cpu_scalar_simd\"", false);
  f = (fixture){.fail = true};
  check(!zg_run_with_backend(&sim, &r, limit, &ops) && r.dispatch_failed &&
            r.dispatches == 3 && f.closes == 1,
        "incomplete dispatch");
  evidence(&r, "\"dispatch_failed\":true", false);
  f = (fixture){.corrupt = true};
  check(!zg_run_with_backend(&sim, &r, limit, &ops) && !r.parity &&
            r.dispatches == ZG_STEPS && r.digest == ZG_GOLDEN && f.closes == 1,
        "golden digest cannot mask acceleration mismatch");
  evidence(&r, "\"parity\":false", false);
}
int main(void) {
  graph();
  budget();
  governor();
  benchmark();
  zgpuqual_backend_ops ops = {.adapter_kind = ZG_DISCRETE,
                              .vendor_id = 123,
                              .init = init,
                              .dispatch_step = step,
                              .shutdown = shutdown};
  qualification(ops);
  recovery(ops);
  repeated_loss(ops);
  rejection(ops);
  return failures ? 1 : 0;
}
