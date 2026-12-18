/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#ifndef ZBENCH_H
#define ZBENCH_H

#include <stddef.h>
#include <stdint.h>

typedef bool (*zbench_clock)(void *context, uint64_t *ns);

typedef struct {
    void (*operation)(void *context);
    void *context;
    zbench_clock clock; /* absent clock reads TIME_UTC */
    void *clock_context;
    size_t warmup, samples; /* warmup batches, then timed batches */
    uint32_t operations;    /* operation calls inside one batch */
} zbench_config;

typedef struct {
    size_t count;
    long double min, p50, p95, p99, max, trimmed_mean, stddev; /* nanoseconds per operation */
    long double ops_sec;
    uint64_t ops_sec_floor;
} zbench_summary;

typedef struct {
    int64_t change_bp; /* above zero means the new run is slower */
    bool regression;
} zbench_comparison;

/* Stores min(samples, capacity) batch durations sorted ascending, then fills out. */
bool zbench_run(const zbench_config *config, uint64_t *ring, size_t capacity,
                zbench_summary *out);

/* Sorts durations in the sample array. operations 1 treats each value as ns/op. */
bool zbench_summarize(uint64_t *samples, size_t count, uint32_t operations,
                      zbench_summary *out);

bool zbench_compare(long double baseline_ns, long double current_ns,
                    uint32_t threshold_bp, zbench_comparison *out);

/* Writes a JSON report. comparison may be null. A short buffer stays empty. */
bool zbench_report_json(char *buffer, size_t capacity, const zbench_summary *summary,
                        const zbench_comparison *comparison);

#endif
