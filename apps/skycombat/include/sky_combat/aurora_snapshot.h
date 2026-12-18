/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#ifndef AURORA_SNAPSHOT_H
#define AURORA_SNAPSHOT_H
#include <stddef.h>
#include <stdint.h>

enum aurora_source { AURORA_UNAVAILABLE, AURORA_SIMULATION, AURORA_IMPORTED };
enum aurora_field {
    AU_HEIGHT, AU_TIP_SECONDS, AU_SYNCED, AU_IN, AU_OUT, AU_P95_MS, AU_RX_MIBPS,
    AU_LANDED, AU_CI, AU_WAITING, AU_PASS_PCT, AU_PEERS, AU_ONLINE, AU_TOTAL,
    AU_FIELD_COUNT
};
typedef struct {
    double value;
    enum aurora_source source;
} aurora_reading;

typedef struct {
    char label[33];
    aurora_reading online, cpu_pct;
} aurora_host;

typedef struct aurora_snapshot {
    uint64_t generation;
    int64_t observed_sec;
    enum aurora_source mode;
    bool timestamped;
    aurora_reading fields[AU_FIELD_COUNT];
    aurora_host fleet[4];
} aurora_snapshot;

typedef struct {
    bool is_stale;
    uint64_t age_sec;
    const char *badge;
} aurora_status;

/* Start with {0} or default_sim. All keys required, null metrics unavailable.
 * Imported snapshots require observedAt. One timestamp covers all fields. */
bool aurora_snapshot_accept(aurora_snapshot *state, const char *json, size_t len);
bool aurora_snapshot_equal(const aurora_snapshot *a, const aurora_snapshot *b);
aurora_snapshot aurora_snapshot_default_sim(void);
aurora_status aurora_snapshot_status(const aurora_snapshot *state, int64_t now_sec);
void aurora_format(aurora_reading r, char out[static 32]);
#endif
