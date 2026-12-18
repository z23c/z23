/* purpose: Short-burst thread fan-out for Ironwood Halo2 proving and Vesta MSM. */
/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#ifndef ZCL_ENGINE_SERVICES_IRONWOOD_PARALLEL_H
#define ZCL_ENGINE_SERVICES_IRONWOOD_PARALLEL_H

#include <stddef.h>

#define IRONWOOD_MAX_THREADS 16u

typedef void (*ironwood_range_fn)(void *ctx, size_t lo, size_t hi, unsigned tid);

/* Returns the active worker count (auto-detected up to IRONWOOD_MAX_THREADS,
 * or the override set via ironwood_prover_set_threads()). */
unsigned ironwood_prover_threads(void);

/* Override worker count (0 restores automatic CPU detection). */
void ironwood_prover_set_threads(unsigned n);

/* Execute fn(ctx, lo, hi, tid) across [0, n) in grain-sized chunks using up to
 * ironwood_prover_threads() short-burst worker threads (joined before return). */
void ironwood_parallel_for(size_t n, size_t grain, ironwood_range_fn fn, void *ctx);

#endif
