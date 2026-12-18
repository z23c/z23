/* purpose: Short-burst thread fan-out for Ironwood Halo2 proving and Vesta MSM. */
/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
// one-result-type-ok:parallel-loop-infallible
#include "ironwood_parallel.h"
#include <pthread.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stddef.h>
#if defined(_WIN32)
#include <windows.h>
#else
#include <unistd.h>
#endif

static _Atomic unsigned g_iw_threads = 0u;

void ironwood_prover_set_threads(unsigned n)
{
    if (n > IRONWOOD_MAX_THREADS) n = IRONWOOD_MAX_THREADS;
    atomic_store_explicit(&g_iw_threads, n, memory_order_relaxed);
}

static long iw_online_cpus(void)
{
#if defined(_WIN32)
    DWORD active = GetActiveProcessorCount(ALL_PROCESSOR_GROUPS);
    if (active > 0) return (long)active;
    SYSTEM_INFO si;
    GetSystemInfo(&si);
    return (long)si.dwNumberOfProcessors;
#elif defined(_SC_NPROCESSORS_ONLN)
    return sysconf(_SC_NPROCESSORS_ONLN);
#else
    return 1;
#endif
}

unsigned ironwood_prover_threads(void)
{
    unsigned n = atomic_load_explicit(&g_iw_threads, memory_order_relaxed);
    if (n != 0u) return n;
    long online = iw_online_cpus();
    if (online <= 1) return 1u;
    if (online > (long)IRONWOOD_MAX_THREADS) return IRONWOOD_MAX_THREADS;
    return (unsigned)online;
}

struct iw_par_run {
    ironwood_range_fn fn;
    void *ctx;
    size_t n;
    size_t grain;
    atomic_size_t next;
    atomic_uint tid;
};

static void *iw_par_worker(void *arg)
{
    struct iw_par_run *run = arg;
    unsigned tid = atomic_fetch_add_explicit(&run->tid, 1u, memory_order_relaxed);
    for (;;) {
        size_t lo = atomic_fetch_add_explicit(&run->next, run->grain, memory_order_relaxed);
        if (lo >= run->n) break;
        size_t hi = (run->n - lo > run->grain) ? (lo + run->grain) : run->n;
        run->fn(run->ctx, lo, hi, tid);
    }
    return NULL;
}

void ironwood_parallel_for(size_t n, size_t grain, ironwood_range_fn fn, void *ctx)
{
    if (!fn || n == 0u) return;
    if (grain == 0u) grain = 1u;

    unsigned threads = ironwood_prover_threads();
    size_t chunks = (n - 1u) / grain + 1u;
    if (threads > chunks) threads = (unsigned)chunks;
    if (threads <= 1u) {
        fn(ctx, 0u, n, 0u);
        return;
    }

    struct iw_par_run run = {
        .fn = fn, .ctx = ctx, .n = n, .grain = grain,
        .next = 0u, .tid = 0u
    };
    pthread_t workers[IRONWOOD_MAX_THREADS];
    pthread_attr_t attr;
    bool has_attr = (pthread_attr_init(&attr) == 0);
    if (has_attr) (void)pthread_attr_setstacksize(&attr, 2u * 1024u * 1024u);
    unsigned started = 0u;
    for (unsigned t = 1u; t < threads; ++t) {
        if (pthread_create(&workers[started], has_attr ? &attr : NULL, iw_par_worker, &run) == 0) /* raw-pthread-ok: short-burst-joined-immediately */
            ++started;
    }
    if (has_attr) pthread_attr_destroy(&attr);
    iw_par_worker(&run);
    for (unsigned t = 0u; t < started; ++t)
        pthread_join(workers[t], NULL);
}
