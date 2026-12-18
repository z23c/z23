/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zgpuqual/zgpuqual.h"
#include <inttypes.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

bool zg_reserve(zg_device *d, uint64_t bytes) {
  if (!d || !bytes || d->used > d->ceiling || bytes > d->ceiling - d->used)
    return false;
  if (d->lost) {
    d->lost = false;
    d->recoveries++;
  }
  d->used += bytes;
  if (d->used > d->peak)
    d->peak = d->used;
  return true;
}
unsigned zg_fit(zg_device *d, uint64_t bytes) {
  for (unsigned scale = 100; scale >= 25; scale /= 2) {
    if (zg_reserve(d, bytes))
      return scale;
    bytes = bytes / 4 + (bytes % 4 != 0);
  }
  return 0;
}
void zg_lose(zg_device *d) {
  d->used = 0;
  d->lost = true;
}

bool zg_schedule(const zg_pass *p, unsigned n, zg_plan *out) {
  if (!out)
    return false;
  *out = (zg_plan){0};
  if (!p || !n || n > ZG_PASSES)
    return false;
  zg_plan plan = {0};
  uint32_t done = 0;
  for (unsigned k = 0; k < n; k++) {
    unsigned i = 0;
    while (i < n && ((done & (1u << i)) || (p[i].dependencies & ~done)))
      i++;
    if (i == n)
      return false;
    plan.order[k] = i;
    done |= 1u << i;
    // A more recent write supersedes earlier accesses to that resource.
    uint32_t visible = UINT32_MAX;
    for (unsigned j = k; j > 0; j--) {
      unsigned prior = plan.order[j - 1];
      zg_barrier b = {prior, i, visible & p[prior].reads & p[i].writes,
                      visible & p[prior].writes & p[i].reads,
                      visible & p[prior].writes & p[i].writes};
      if (b.read_write || b.write_read || b.write_write)
        plan.barriers[plan.count++] = b;
      visible &= ~p[prior].writes;
    }
  }
  *out = plan;
  return true;
}

void zg_seed(zg_state *s, unsigned dims) {
  uint32_t seed = 12345;
  memset(s, 0, sizeof(*s));
  for (unsigned i = 0; i < (dims == 2 ? 2 : 3) * ZG_PARTICLES; i++) {
    seed = seed * 1664525u + 1013904223u;
    s->x[i] = seed >> 16;
    s->v[i] = (int32_t)((seed >> 8) & 127) - 64;
  }
}
static unsigned cell(const zg_state *s, unsigned i) {
  return (s->x[i] >> 11) | ((s->x[i + ZG_PARTICLES] >> 11) << 5) |
         ((s->x[i + 2 * ZG_PARTICLES] >> 11) << 10);
}
// Short-range attractive particle mesh. Wrap each axis independently.
static void forces(zg_state *s, int32_t *mass, unsigned dims) {
  memset(mass, 0, 32768 * sizeof(*mass));
  for (unsigned i = 0; i < ZG_PARTICLES; i++)
    mass[cell(s, i)]++;
  for (unsigned i = 0; i < ZG_PARTICLES; i++) {
    unsigned c = cell(s, i);
    for (unsigned axis = 0; axis < dims; axis++) {
      unsigned stride = 1u << (5 * axis), mask = 31u * stride;
      unsigned left = (c & ~mask) | ((c - stride) & mask);
      unsigned right = (c & ~mask) | ((c + stride) & mask);
      s->a[i + axis * ZG_PARTICLES] = mass[right] - mass[left];
    }
  }
}
static void integrate(zg_state *s) {
  for (unsigned i = 0; i < ZG_VALUES; i++) {
    int w = s->v[i] + s->a[i];
    w = w > 512 ? 512 : w;
    w = w < -512 ? -512 : w;
    s->v[i] = w;
    s->x[i] = (s->x[i] + (uint32_t)w) & 65535u;
  }
}
static void advance(zg_state *s, int32_t *mass, unsigned dims, bool scalar) {
  forces(s, mass, dims);
  if (!scalar) {
    integrate(s);
    return;
  }
  for (unsigned i = 0; i < ZG_PARTICLES; i++) {
    for (unsigned j = i; j < ZG_VALUES; j += ZG_PARTICLES) {
      int v = s->v[j] + s->a[j];
      if (v > 512)
        v = 512;
      if (v < -512)
        v = -512;
      s->v[j] = v;
      s->x[j] = (uint32_t)((int)s->x[j] + 65536 + v) % 65536;
    }
  }
}
void zg_step(zg_sim *sim, unsigned dims, bool scalar) {
  advance(&sim->state, sim->mass, dims == 2 ? 2 : 3, scalar);
}
bool zg_state_equal(const zg_state *a, const zg_state *b) {
  return !memcmp(a->x, b->x, sizeof(a->x)) &&
         !memcmp(a->v, b->v, sizeof(a->v)) && !memcmp(a->a, b->a, sizeof(a->a));
}
uint64_t zg_digest(const zg_state *s) {
  uint64_t h = UINT64_C(14695981039346656037);
  for (unsigned i = 0; i < ZG_VALUES; i++) {
    uint32_t words[] = {s->x[i], (uint32_t)s->v[i]};
    for (unsigned j = 0; j < 2; j++)
      for (unsigned shift = 0; shift < 32; shift += 8) {
        h ^= (words[j] >> shift) & 255u;
        h *= UINT64_C(1099511628211);
      }
  }
  return h;
}
static double quality_cap(double temp, double battery) {
  return temp >= 85 || battery <= 10   ? 0.5
         : temp >= 75 || battery <= 25 ? 0.75
                                       : 1;
}
void zg_adjust(zg_quality *q, double ms, double temp, double battery) {
  if (!q->scale)
    q->scale = 1;
  q->average_ms = q->average_ms ? 0.8 * q->average_ms + 0.2 * ms : ms;
  double cap = quality_cap(temp, battery);
  if (q->average_ms > 1000.0 / 60 + 0.5 || q->scale > cap + 0.001) {
    q->scale -= 0.025;
    q->headroom = 0;
  } else if (q->average_ms < 15.5 && q->scale < cap - 0.001) {
    if (++q->headroom == 12) {
      q->scale += 0.025;
      q->headroom = 0;
    }
  } else
    q->headroom = 0;
  if (q->scale < 0.25)
    q->scale = 0.25;
  if (q->scale > 1)
    q->scale = 1;
  q->lod = q->scale > 0.85 ? 3 : q->scale > 0.6 ? 2 : 1;
  q->substeps = q->lod;
}

static void finish_frame(zg_result *r, struct timespec start) {
  struct timespec end;
  if (timespec_get(&end, TIME_UTC) == TIME_UTC &&
      (end.tv_sec > start.tv_sec ||
       (end.tv_sec == start.tv_sec && end.tv_nsec >= start.tv_nsec)))
    zg_adjust(&r->quality,
              (end.tv_sec - start.tv_sec) * 1000.0 +
                  (end.tv_nsec - start.tv_nsec) / 1e6,
              25, 100);
}
enum { VERIFY, INTEGRATE, GRID, REFERENCE };
static bool open_backend(const zgpuqual_backend_ops *ops, zg_result *r,
                         const zg_state *snapshot) {
  if (!ops || !ops->dispatch_step || r->device.ceiling < sizeof(*snapshot))
    return false;
  if (ops->init && !ops->init(ops->ctx, snapshot))
    return false;
  r->device.type = ops->adapter_kind;
  r->device.vendor = ops->vendor_id;
  r->device.workgroup_limit = ops->workgroup_limit;
  r->is_physical_hardware = ops->is_physical_hardware;
  return zg_reserve(&r->device, sizeof(*snapshot));
}
static void close_backend(const zgpuqual_backend_ops *ops, zg_result *r) {
  if (ops && ops->shutdown)
    ops->shutdown(ops->ctx);
  r->device.used = 0;
}
static bool dispatch(zg_sim *sim, zg_result *r,
                     const zgpuqual_backend_ops *ops) {
  zg_dispatch_status status = ops->dispatch_step(ops->ctx, &sim->state);
  if (status == ZG_DEVICE_LOST) {
    close_backend(ops, r);
    zg_lose(&r->device);
    // The reference still holds the previous verified tick. Discard even
    // partially written output and regenerate this tick's acceleration.
    sim->state = sim->reference;
    forces(&sim->state, sim->mass, 3);
    if (!open_backend(ops, r, &sim->state))
      return false;
    status = ops->dispatch_step(ops->ctx, &sim->state);
  }
  if (status != ZG_OK) {
    close_backend(ops, r);
    if (status == ZG_DEVICE_LOST)
      zg_lose(&r->device);
    return false;
  }
  r->dispatches++;
  return true;
}
static bool execute_step(zg_sim *sim, zg_result *r, const zg_plan *plan,
                         const zgpuqual_backend_ops *ops) {
  for (unsigned k = 0; k < 4; k++) {
    switch (plan->order[k]) {
    case GRID:
      forces(&sim->state, sim->mass, 3);
      break;
    case INTEGRATE:
      if (!ops)
        integrate(&sim->state);
      else if (!dispatch(sim, r, ops)) {
        r->dispatch_failed = true;
        return false;
      }
      break;
    case REFERENCE:
      advance(&sim->reference, sim->mass, 3, true);
      break;
    case VERIFY:
      return zg_state_equal(&sim->state, &sim->reference);
    }
  }

  return false;
}
bool zg_run_with_backend(zg_sim *sim, zg_result *r, uint64_t limit,
                         const zgpuqual_backend_ops *ops) {
  if (!sim || !r)
    return false;
  *r = (zg_result){.device.ceiling = limit};
  // State, acceleration and reference occupy resource bits 0, 1 and 2.

  const zg_pass passes[] = {
      [VERIFY] = {(1u << INTEGRATE) | (1u << REFERENCE), 7, 0},
      [INTEGRATE] = {1u << GRID, 3, 1},
      [GRID] = {0, 1, 2},
      [REFERENCE] = {1u << INTEGRATE, 4, 4}};
  zg_plan plan;
  if (!zg_schedule(passes, 4, &plan))
    return false;
  zg_seed(&sim->state, 3);
  sim->reference = sim->state;
  if (!open_backend(ops, r, &sim->state))
    ops = NULL;
  bool ok = true;
  unsigned remaining = 0;
  struct timespec start = {0};
  bool timed = false;
  for (unsigned step = 0; step < ZG_STEPS && ok; step++) {
    if (!remaining) {
      remaining = r->quality.substeps ? r->quality.substeps : 1;
      timed = timespec_get(&start, TIME_UTC) == TIME_UTC;
    }
    ok = execute_step(sim, r, &plan, ops);
    if (--remaining == 0 && timed)
      finish_frame(r, start);
  }
  if (!r->dispatch_failed)
    close_backend(ops, r);
  r->digest = zg_digest(&sim->state);
  r->parity = ok && r->digest == ZG_GOLDEN;
  return r->parity;
}
bool zg_run(zg_sim *sim, zg_result *r, uint64_t limit) {
  return zg_run_with_backend(sim, r, limit, NULL);
}
static bool hardware_verified(const zg_result *r) {
  return r->is_physical_hardware && !r->dispatch_failed &&
         r->dispatches == ZG_STEPS && r->parity && r->digest == ZG_GOLDEN &&
         (r->device.type == ZG_INTEGRATED || r->device.type == ZG_DISCRETE);
}
bool zgpuqual_report_json(const zg_result *r, char *buf, size_t cap) {
  if (!r || !buf || !cap)
    return false;
  const char *names[] = {"CPU-Fallback", "Software", "Integrated", "Discrete",
                         "Other"};
  if ((unsigned)r->device.type >= sizeof(names) / sizeof(names[0]))
    return false;
  bool verified = hardware_verified(r);
  int n =
      snprintf(buf, cap,
               "{\"backend\":\"%s\",\"dispatch_failed\":%s,\"adapter\":\"%s\","
               "\"vendor_id\":%" PRIu32 ","
               "\"workgroup_limit\":%" PRIu32 ",\"vram_limit\":%" PRIu64
               ",\"peak_bytes\":%" PRIu64 ",\"recoveries\":%" PRIu32
               ",\"dispatches\":%u,\"hardware_verified\":%s,"
               "\"parity\":%s,\"digest\":\"%016" PRIx64
               "\",\"lod\":%u,\"substeps\":%u,\"scale_percent\":%u}",
               r->dispatches == ZG_STEPS             ? "injected"
               : r->dispatch_failed || r->dispatches ? "incomplete"
                                                     : "cpu_scalar_simd",
               r->dispatch_failed ? "true" : "false", names[r->device.type],
               r->device.vendor, r->device.workgroup_limit, r->device.ceiling,
               r->device.peak, r->device.recoveries, r->dispatches,
               verified ? "true" : "false", r->parity ? "true" : "false",
               r->digest, r->quality.lod, r->quality.substeps,
               (unsigned)(r->quality.scale * 100 + 0.5));
  return n >= 0 && (size_t)n < cap;
}
