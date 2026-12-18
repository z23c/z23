/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * world_metrics: zero-heap telemetry for the multiplayer world server.
 *
 * Every byte lives in the caller's struct world_metrics: nothing here
 * allocates, locks, or reads a clock. Times are readings of the caller's
 * monotonic microsecond clock. Latency percentiles are the integer
 * nearest-rank percentiles of zprofile_ring over the last
 * WORLD_METRICS_WINDOW samples of each phase.
 *
 * One struct serves one server loop. Its entry points are not
 * thread-safe: call them from one thread or serialize callers externally.
 * Do not copy or move the struct once initialized: each ring points into
 * the sample array beside it. Counters saturate at UINT64_MAX instead of
 * wrapping. A NULL metrics pointer is ignored, and a format call with one
 * returns 0. */
#ifndef SKY_COMBAT_WORLD_METRICS_H
#define SKY_COMBAT_WORLD_METRICS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "zplaytest/zplaytest.h"

enum {
    WORLD_METRICS_WINDOW = 256u,          /* samples kept per phase ring */
    WORLD_METRICS_PHASES = 5u,
    WORLD_METRICS_JSON_CAP = 4096u,       /* char buffer that always holds a status document */
    WORLD_METRICS_PATH_MAX = 4096u,       /* longest path world_metrics_write_atomic accepts, in bytes */
    WORLD_METRICS_BUDGET_60HZ_US = 16667u /* budget world_metrics_init applies when told 0 */
};

/* Each phase owns one ring. WORLD_MP_TICK is the whole tick and is
 * written only by world_metrics_tick_end; the other four are segments
 * of it, written by world_metrics_phase_mark. */
enum world_metrics_phase {
    WORLD_MP_TICK = 0,
    WORLD_MP_SIM,
    WORLD_MP_AOI,
    WORLD_MP_ENCODE,
    WORLD_MP_IO
};

/* Each event adds one to the counter of the same name (WORLD_ME_BASELINE_MISS
 * to baseline_misses). A value outside the enum is ignored. */
enum world_metrics_event {
    WORLD_ME_JOIN = 0,
    WORLD_ME_LEAVE,
    WORLD_ME_TIMEOUT,
    WORLD_ME_RESPAWN,
    WORLD_ME_KO,
    WORLD_ME_RING,
    WORLD_ME_BASELINE_MISS
};

/* Lifetime totals since world_metrics_init. */
struct world_metrics_counters {
    uint64_t ticks;
    uint64_t over_budget;        /* ticks that ran longer than budget_us */
    uint64_t joins;
    uint64_t leaves;
    uint64_t timeouts;
    uint64_t respawns;
    uint64_t kos;
    uint64_t rings;
    uint64_t baseline_misses;
    uint64_t pkts_in;            /* every packet received, stale or rejected ones included */
    uint64_t pkts_out;
    uint64_t pkts_stale;
    uint64_t pkts_rejected;
    uint64_t bytes_in;           /* wire bytes received */
    uint64_t bytes_out;          /* wire bytes sent */
    uint64_t snap_raw_bytes;     /* snapshot bytes before compression */
    uint64_t snap_wire_bytes;    /* the same snapshots after compression */
    uint64_t snap_count;
    uint64_t aoi_entities_total; /* entity rows over every snapshot */
    uint64_t input_gaps;         /* ticks run without fresh input */
};

struct world_metrics {
    struct zprofile_ring ring[WORLD_METRICS_PHASES];
    struct zprofile_sample samples[WORLD_METRICS_PHASES][WORLD_METRICS_WINDOW];
    uint32_t scratch[WORLD_METRICS_WINDOW]; /* percentile scratch; private to the module */
    uint32_t budget_us;
    uint64_t tick_start_us;
    uint64_t phase_mark_us;
    uint64_t started_us;
    uint64_t last_report_us; /* start of the rate interval: now_us of the report that last advanced it */
    uint64_t report_seq;     /* intervals closed so far */
    uint32_t players_active;
    uint32_t players_peak;
    uint32_t aoi_rows_last_tick; /* entity rows of the tick in progress, so of the last one once it ended */
    struct world_metrics_counters total;
    struct world_metrics_counters prev; /* total as of the report that last advanced the interval */
};

/* Clears m and starts its clock at now_us. budget_us 0 selects
 * WORLD_METRICS_BUDGET_60HZ_US. */
void world_metrics_init(struct world_metrics *m, uint64_t now_us, uint32_t budget_us);

/* Opens a tick and zeroes aoi_rows_last_tick. */
void world_metrics_tick_begin(struct world_metrics *m, uint64_t now_us);

/* Records now_us minus the previous mark or tick start as one sample of
 * ph, then moves the mark to now_us. WORLD_MP_TICK and a value outside
 * the enum change nothing. A clock that went backwards records 0. */
void world_metrics_phase_mark(struct world_metrics *m, enum world_metrics_phase ph, uint64_t now_us);

/* Closes the tick: records its whole length in the WORLD_MP_TICK ring,
 * publishes players_active, raises players_peak, counts the tick in
 * total.ticks and, when it ran longer than budget_us, in total.over_budget. */
void world_metrics_tick_end(struct world_metrics *m, uint64_t now_us, uint32_t active_players);

void world_metrics_event(struct world_metrics *m, enum world_metrics_event ev);

/* One received packet of `bytes` wire bytes: pkts_in and bytes_in always,
 * pkts_stale and pkts_rejected when flagged. Both flags may apply. */
void world_metrics_ingress(struct world_metrics *m, uint32_t bytes, bool stale, bool rejected);

/* One sent packet of `bytes` wire bytes. */
void world_metrics_egress(struct world_metrics *m, uint32_t bytes);

/* One snapshot sent, `entity_rows` long: adds to snap_count,
 * snap_raw_bytes, snap_wire_bytes and aoi_entities_total, and to
 * aoi_rows_last_tick. */
void world_metrics_snapshot(struct world_metrics *m, uint32_t raw_bytes, uint32_t wire_bytes,
                            uint32_t entity_rows);

/* Adds missed_ticks to input_gaps. */
void world_metrics_input_gap(struct world_metrics *m, uint32_t missed_ticks);

/* Formats the status document, schema "zcl.mmo_status.v1": one line of
 * integer-only JSON with no trailing newline, NUL-terminated. Returns
 * its length, or 0 with buf untouched when buf cannot hold it.
 *
 *   schema, seq, ts_unix, uptime_s
 *   window      ticks (samples in the TICK ring), budget_us, over_budget (in the ring)
 *   tick, sim, aoi, encode, io
 *               n, min_us, mean_us, p50_us, p95_us, p99_us, max_us; all 0 while the ring is empty
 *   players     active, peak
 *   counters    every field of struct world_metrics_counters, lifetime
 *   interval_us, then per second over that interval:
 *               bytes_in_per_sec, bytes_out_per_sec, pkts_in_per_sec, pkts_out_per_sec
 *   snap_compression_permille  snap_wire_bytes * 1000 / snap_raw_bytes, lifetime
 *   aoi_entities_avg_x100      entity rows per snapshot * 100, lifetime
 *
 * Every quotient is floored integer math that never wraps: a rate too
 * large for uint64_t is reported as UINT64_MAX, and an interval with no
 * time in it gives 0. The interval is the time since the report that last
 * advanced it (since init for the first one). advance_interval closes
 * that interval, but only once the document fit in buf: it copies total
 * into prev, restarts the interval at now_us and increments report_seq,
 * which the document reports as seq. Without advance_interval nothing
 * changes, so any reader may look at any time. */
size_t world_metrics_format_status_json(struct world_metrics *m, uint64_t now_us, uint64_t unix_ts,
                                        char *buf, size_t cap, bool advance_interval);

/* One log line, with the same rules for buf and the same interval:
 * MMO_TELEMETRY ticks=<counters.ticks> players=<players.active>
 * tick_p50_us= tick_p95_us= tick_p99_us= tick_max_us= bytes_out_per_sec= */
size_t world_metrics_format_summary_line(struct world_metrics *m, uint64_t now_us, char *buf, size_t cap);

/* Writes data to path so a reader sees either the previous file or all of
 * data: a temporary beside path is fully written, then renamed over it.
 * The temporary and every descriptor are released on each exit path. No
 * fsync: telemetry is rewritten by the next report. False for a NULL or
 * empty path, NULL data with a length, a path of WORLD_METRICS_PATH_MAX
 * bytes or more, or a directory that does not exist. */
bool world_metrics_write_atomic(const char *path, const char *data, size_t len);

#endif /* SKY_COMBAT_WORLD_METRICS_H */
