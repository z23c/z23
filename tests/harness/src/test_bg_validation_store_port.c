/* SPDX-License-Identifier: Apache-2.0
 * Copyright 2026 Rhett Creighton
 *
 * Tests for the bg_validation_store seam.
 *
 * Exercises the sqlite adapter through its port surface against an
 * ISOLATED in-memory node DB (the real state-kv schema, never the live
 * node DB):
 *
 *   1. A fresh store has no cursor -> load_progress returns false and
 *      leaves the out-parameter untouched (caller restarts from genesis).
 *   2. save_progress(h) then load_progress reads back exactly h.
 *   3. save_progress overwrites the prior cursor (highest-wins is the
 *      caller's job; the store just round-trips the last value written).
 *   4. save_progress(-1) clears the cursor back to the genesis-restart
 *      sentinel (the stop/reset path), and it round-trips.
 *   5. Coverage semantics are absent on legacy data and round-trip when set.
 *   6. Guard rails: bind rejects a NULL out_port; a port bound over a
 *      NULL / closed DB degrades to "no cursor" / "save no-ops" without
 *      crashing.
 */

#include "test/test_core.h"

#include "adapters/outbound/persistence/bg_validation_store_sqlite.h"
#include "ports/bg_validation_store_port.h"
#include "models/database.h"
#include "services/bg_validation_service.h"

#include <string.h>
#include <limits.h>
#include <stdio.h>

#define BGV_CHECK(name, expr) do {                          \
    printf("bg_validation_store_port: %s... ", (name));     \
    if ((expr)) { printf("OK\n"); }                         \
    else { printf("FAIL\n"); failures++; }                  \
} while (0)

static int test_malformed_ints(struct node_db *ndb, struct bg_validation_store_port *store)
{
    int failures = 0;
    uint8_t oversized[sizeof(int64_t) + 1] = {0};
    int64_t value = 3;
    int height = 42;
    memcpy(oversized, &value, sizeof value);
    BGV_CHECK("oversized progress refused",
              node_db_state_set(ndb, "bg_validation_height", oversized, sizeof oversized) &&
              !store->load_progress(store->self, &height) && height == 42);
    BGV_CHECK("oversized coverage refused",
              node_db_state_set(ndb, "bg_validation_coverage_version", oversized, sizeof oversized) &&
              !store->load_coverage_version(store->self, &value) && value == 3);
    BGV_CHECK("oversized skips refused",
              node_db_state_set(ndb, "bg_validation_skipped_no_undo", oversized, sizeof oversized) &&
              !store->load_skips(store->self, &value) && value == 3);
    return failures;
}

static int test_out_of_range_ints(struct node_db *ndb, struct bg_validation_store_port *store)
{
    int failures = 0;
    int64_t value = 3;
    int height = 42;
    BGV_CHECK("out of range progress refused",
              node_db_state_set_int(ndb, "bg_validation_height", (int64_t)INT_MAX + 1) &&
              !store->load_progress(store->self, &height) && height == 42 &&
              node_db_state_set_int(ndb, "bg_validation_height", -2) &&
              !store->load_progress(store->self, &height));
    BGV_CHECK("negative skips and coverage refused",
              node_db_state_set_int(ndb, "bg_validation_skipped_no_undo", -1) &&
              !store->load_skips(store->self, &value) && value == 3 &&
              node_db_state_set_int(ndb, "bg_validation_coverage_version", -1) &&
              !store->load_coverage_version(store->self, &value) && value == 3);
    return failures;
}

static int test_witness_store(struct node_db *ndb, struct bg_validation_store_port *store)
{
    int failures = 0;
    uint8_t witness[32], loaded[32], before[32];
    memset(witness, 0x29, sizeof witness);
    memset(loaded, 0x81, sizeof loaded);
    memcpy(before, loaded, sizeof before);
    int witness_height = 777;
    int64_t witness_coverage = -1;
    BGV_CHECK("missing witness leaves outputs unchanged",
              !store->load_witness(store->self, &witness_height, loaded, &witness_coverage) &&
              witness_height == 777 && !memcmp(loaded, before, sizeof loaded));
    BGV_CHECK("witness round-trips exact height and hash",
              store->save_witness(store->self, 259, witness, BG_VALIDATION_COVERAGE_VERSION) &&
              store->load_witness(store->self, &witness_height, loaded, &witness_coverage) &&
              witness_height == 259 && witness_coverage == BG_VALIDATION_COVERAGE_VERSION && !memcmp(loaded, witness, sizeof loaded));
    BGV_CHECK("reset invalidates old witness before cursor restart",
              store->save_progress(store->self, -1) &&
              !store->load_witness(store->self, &witness_height, loaded, &witness_coverage));
    uint8_t malformed[49] = {0};
    malformed[0] = 1;
    BGV_CHECK("oversized witness is refused",
              node_db_state_set(ndb, "bg_validation_genesis_witness_v1", malformed, sizeof malformed) &&
              !store->load_witness(store->self, &witness_height, loaded, &witness_coverage));
    malformed[0] = 2;
    BGV_CHECK("unknown witness version is refused",
              node_db_state_set(ndb, "bg_validation_genesis_witness_v1", malformed, 48) &&
              !store->load_witness(store->self, &witness_height, loaded, &witness_coverage));
    BGV_CHECK("negative witness height is refused",
              !store->save_witness(store->self, -1, witness, BG_VALIDATION_COVERAGE_VERSION));

    return failures;
}

int test_bg_validation_store_port(void)
{
    int failures = 0;

    BGV_CHECK("legacy coverage cannot short-circuit validation",
              !bg_validation_test_coverage_version_current(0));
    BGV_CHECK("a rev-only (v1) cursor cannot short-circuit validation",
              !bg_validation_test_coverage_version_current(1));
    BGV_CHECK("current coverage resumes from the persisted cursor",
              bg_validation_test_coverage_version_current(
                  BG_VALIDATION_COVERAGE_VERSION));

    /* ---- Round-trip through the port over an in-memory node DB ---- */
    {
        struct node_db ndb;
        BGV_CHECK("open in-memory node db",
                  node_db_open(&ndb, ":memory:") && ndb.open);

        struct bg_validation_store_port store = {0};
        BGV_CHECK("bind store port",
                  bg_validation_store_sqlite_bind(&ndb, &store));

        /* 1. fresh store: no cursor. */
        int h = 12345;            /* sentinel; must stay untouched */
        BGV_CHECK("fresh load returns false",
                  !store.load_progress(store.self, &h));
        BGV_CHECK("fresh load leaves out untouched", h == 12345);
        int64_t version = 77;
        BGV_CHECK("fresh coverage version is absent",
                  !store.load_coverage_version(store.self, &version) &&
                  version == 77);

        /* 2. save then load. */
        BGV_CHECK("save 1000 succeeds",
                  store.save_progress(store.self, 1000));
        int got = 0;
        BGV_CHECK("load after save returns true",
                  store.load_progress(store.self, &got));
        BGV_CHECK("loaded cursor == 1000", got == 1000);

        /* 3. overwrite. */
        BGV_CHECK("save 2000 overwrites",
                  store.save_progress(store.self, 2000));
        got = 0;
        BGV_CHECK("load reads overwritten 2000",
                  store.load_progress(store.self, &got) && got == 2000);

        /* 4. clear to the genesis-restart sentinel. */
        BGV_CHECK("save -1 clears cursor",
                  store.save_progress(store.self, -1));
        got = 0;
        BGV_CHECK("load reads cleared -1",
                  store.load_progress(store.self, &got) && got == -1);
        BGV_CHECK("coverage version round-trips",
                  store.save_coverage_version(store.self, 1) &&
                  store.load_coverage_version(store.self, &version) &&
                  version == 1);

        failures += test_witness_store(&ndb, &store);
        failures += test_malformed_ints(&ndb, &store);
        failures += test_out_of_range_ints(&ndb, &store);

        node_db_close(&ndb);
    }

    /* ---- Guard rails ---- */
    {
        struct bg_validation_store_port store = {0};
        BGV_CHECK("bind rejects NULL out_port",
                  !bg_validation_store_sqlite_bind((struct node_db *)0x1,
                                                   NULL));

        /* A port bound over a NULL db degrades gracefully. */
        BGV_CHECK("bind accepts NULL db",
                  bg_validation_store_sqlite_bind(NULL, &store));
        int h = 7;
        BGV_CHECK("load over NULL db returns false",
                  !store.load_progress(store.self, &h));
        BGV_CHECK("load over NULL db leaves out untouched", h == 7);
        BGV_CHECK("save over NULL db returns false",
                  !store.save_progress(store.self, 99));
        int64_t version = 7;
        BGV_CHECK("coverage version over NULL db is unavailable",
                  !store.load_coverage_version(store.self, &version) &&
                  !store.save_coverage_version(store.self, 1));
    }

    return failures;
}
