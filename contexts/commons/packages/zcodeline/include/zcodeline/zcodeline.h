/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#ifndef ZCODELINE_H
#define ZCODELINE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* Caller-owned value types. No function allocates or frees. */

enum zcl_author_class {
    ZCL_AUTHOR_HUMAN = 0,
    ZCL_AUTHOR_AGENT_1 = 1,
    ZCL_AUTHOR_AGENT_2 = 2,
    ZCL_AUTHOR_AGENT_3 = 3,
    ZCL_AUTHOR_AGENT_4 = 4,
    ZCL_AUTHOR_UNKNOWN = 5
};

enum zcl_line_flag {
    ZCL_FLAG_ALIVE = 0,
    ZCL_FLAG_DEAD = 1
};

enum zcl_wire {
    ZCL_WIRE_VERSION = 1,
    ZCL_WIRE_HEADER_BYTES = 20,
    ZCL_WIRE_REC_BYTES = 56
};

struct zcl_line_rec {
    uint64_t line_id;
    uint64_t birth_commit;
    uint32_t file_id;
    uint16_t chapter_id;
    uint8_t author_class;
    uint8_t flags;
    uint64_t birth_tick;
    uint64_t death_tick;
    uint32_t churn_count;
    uint32_t fixup_count;
    uint32_t test_hits;
    uint16_t complexity_weight;
};

struct zcl_ledger {
    struct zcl_line_rec *recs;
    uint32_t capacity;
    uint32_t count;
};

struct zcl_km_point {
    uint64_t age;
    uint32_t at_risk;
    uint32_t deaths;
    double survival;
};

struct zcl_scorecard {
    uint32_t alive;
    uint32_t dead;
    uint32_t total;
    double survival_ratio;
    double mean_churn;
    double fixup_density;
    double fragility_score;
};

struct zcl_hotspot {
    uint64_t line_id;
    uint32_t file_id;
    uint16_t chapter_id;
    uint32_t churn_count;
    uint32_t fixup_count;
    uint32_t test_hits;
    uint16_t complexity_weight;
    double fragility;
};

/* Trim leading and trailing space, tab, CR and LF. Hash domain
 * "zcodeline.line.v1", then little-endian birth, file, ordinal and the
 * trimmed length, then the trimmed bytes, with FNV-1a-64. A null text
 * with len > 0 returns 0. */
uint64_t zcl_line_hash(uint64_t birth_commit_hash, uint32_t file_id,
                       uint32_t ordinal, const char *text, size_t len);

/* Storage is caller-owned and is not cleared. A null ledger is ignored.
 * Storage that overlaps the ledger object is refused and the ledger is
 * left empty. */
void zcl_ledger_init(struct zcl_ledger *l, struct zcl_line_rec *storage,
                     uint32_t capacity);

/* Copy one well-formed record. Duplicates, a bad author class, birth_tick
 * of 0, a full ledger, and overlapping buffers leave the ledger unchanged. */
bool zcl_ledger_add_line(struct zcl_ledger *l, const struct zcl_line_rec *line);

/* Bump churn, and fixup when is_fixup is 1. Counts saturate at UINT32_MAX.
 * is_fixup must be 0 or 1. Dead and missing lines leave the ledger unchanged. */
bool zcl_ledger_mark_churn(struct zcl_ledger *l, uint64_t line_id, int is_fixup);

/* Add hits with saturation. Dead and missing lines leave the ledger unchanged. */
bool zcl_ledger_record_test_hit(struct zcl_ledger *l, uint64_t line_id,
                                uint32_t hits);

/* Mark the line dead. death_tick must be >= birth_tick. An already-dead
 * line, a missing line, or an earlier death leaves the ledger unchanged. */
bool zcl_ledger_retire_line(struct zcl_ledger *l, uint64_t line_id,
                            uint64_t death_tick);

/* Product-limit curve at distinct death ages. author_filter < 0 keeps every
 * class; 0..5 keeps one class; a larger filter is rejected. Lines born after
 * now_tick are ignored. Lines still alive at now_tick are right-censored.
 * Failures leave out_pts and out_count unchanged. */
bool zcl_kaplan_meier(const struct zcl_ledger *l, uint64_t now_tick,
                      int author_filter, struct zcl_km_point *out_pts,
                      uint32_t cap, uint32_t *out_count);

/* Lines with this birth commit that are already born at now_tick.
 * out_ratio is alive/total, or 0 when total is 0. */
bool zcl_commit_survival(const struct zcl_ledger *l, uint64_t birth_commit,
                         uint64_t now_tick, uint32_t *out_alive,
                         uint32_t *out_total, double *out_ratio);

/* File aggregate. fragility_score is in [0, 1]. An empty file yields zeros. */
bool zcl_file_scorecard(const struct zcl_ledger *l, uint32_t file_id,
                        uint64_t now_tick, struct zcl_scorecard *out);

/* Alive lines, highest fragility first. Equal scores break toward the
 * smaller line_id. out_count is the number of rows written. */
bool zcl_top_hotspots(const struct zcl_ledger *l, uint64_t now_tick,
                      struct zcl_hotspot *out, uint32_t max_k,
                      uint32_t *out_count);

/* Little-endian header: magic "ZCLN", version 1, zero reserved, count,
 * then FNV-1a-64 over the prefix and the records (not the checksum).
 * Each record is 56 bytes and ends with a zero reserved field.
 * Failures write nothing. */
bool zcl_ledger_encode(const struct zcl_ledger *l, uint8_t *buf, size_t cap,
                       size_t *out_len);
bool zcl_ledger_decode(const uint8_t *buf, size_t len, struct zcl_ledger *out_l,
                       struct zcl_line_rec *storage, uint32_t cap);

/* Fixed known-answer ledger. Returns 0 when the sample cannot be built. */
uint64_t zcl_known_digest(void);

#endif
