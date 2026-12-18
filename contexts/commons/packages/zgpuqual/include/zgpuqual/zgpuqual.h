/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#ifndef ZGPUQUAL_H
#define ZGPUQUAL_H
#include <stddef.h>
#include <stdint.h>

enum {
  ZG_PARTICLES = 100000,
  ZG_VALUES = 3 * ZG_PARTICLES,
  ZG_PASSES = 16,
  ZG_STEPS = 10
};
#define ZG_GOLDEN UINT64_C(0x6daee8486d09db1a)
typedef enum {
  ZG_CPU,
  ZG_SOFTWARE,
  ZG_INTEGRATED,
  ZG_DISCRETE,
  ZG_OTHER
} zg_adapter;
typedef struct {
  zg_adapter type;
  uint32_t vendor, workgroup_limit, recoveries;
  uint64_t ceiling, used, peak;
  bool lost;
} zg_device;
bool zg_reserve(zg_device *d, uint64_t bytes);
unsigned zg_fit(zg_device *d, uint64_t full_bytes);
void zg_lose(zg_device *d);

typedef struct {
  uint32_t dependencies, reads, writes;
} zg_pass;
typedef struct {
  unsigned from, to;
  uint32_t read_write, write_read, write_write;
} zg_barrier;
typedef struct {
  unsigned order[ZG_PASSES], count;
  zg_barrier barriers[ZG_PASSES * (ZG_PASSES - 1) / 2];
} zg_plan;
bool zg_schedule(const zg_pass *passes, unsigned n, zg_plan *plan);

typedef struct {
  uint32_t x[ZG_VALUES];
  int32_t v[ZG_VALUES], a[ZG_VALUES];
} zg_state;
typedef struct {
  zg_state state, reference;
  int32_t mass[32768];
} zg_sim;
void zg_seed(zg_state *s, unsigned dimensions);
void zg_step(zg_sim *sim, unsigned dimensions, bool scalar);
bool zg_state_equal(const zg_state *a, const zg_state *b);
uint64_t zg_digest(const zg_state *s);

typedef struct {
  double scale, average_ms;
  unsigned lod, substeps, headroom;
} zg_quality;
void zg_adjust(zg_quality *q, double ms, double celsius,
               double battery_percent);

typedef struct {
  zg_device device;
  zg_quality quality;
  uint64_t digest;
  unsigned dispatches;
  bool parity, is_physical_hardware, dispatch_failed;
} zg_result;

typedef enum { ZG_OK, ZG_DEVICE_LOST, ZG_FAILED } zg_dispatch_status;

// The host owns ctx. Optional init uploads the seeded or restored snapshot.
// On failure init cleans up itself. Shutdown ends each opened session.
// Dispatch synchronously integrates x and v using a, leaving a unchanged.
// The state is authoritative on every call, including a retry after loss.
typedef struct zgpuqual_backend_ops {
  void *ctx;
  uint32_t vendor_id, workgroup_limit;
  zg_adapter adapter_kind;
  bool is_physical_hardware;
  bool (*init)(void *ctx, const zg_state *snapshot);
  zg_dispatch_status (*dispatch_step)(void *ctx, zg_state *state);
  void (*shutdown)(void *ctx);
} zgpuqual_backend_ops;

bool zg_run_with_backend(zg_sim *sim, zg_result *result, uint64_t limit,
                         const zgpuqual_backend_ops *ops);
bool zg_run(zg_sim *sim, zg_result *result, uint64_t limit);
bool zgpuqual_report_json(const zg_result *result, char *buf, size_t capacity);
#endif
