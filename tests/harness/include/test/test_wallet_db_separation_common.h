/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * Shared fixtures for the wallet_db_separation custody tests: the
 * isolated temp-datadir fixture, the real-migration node.db seed, the
 * legacy-column seed and the read-back helpers used by both
 * test_wallet_db_separation.c and wallet_db_separation_cases.c. The
 * definitions live in test_wallet_db_separation.c. */

#ifndef ZCL_TEST_WALLET_DB_SEPARATION_COMMON_H
#define ZCL_TEST_WALLET_DB_SEPARATION_COMMON_H

#include "test/test_core.h"

#include "wallet/wallet_sqlite_extract.h"

#include <sqlite3.h>

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

struct wds_fixture {
    char datadir[320];
    char dbpath[352];
    char wallet_path[352];
};

bool wds_fixture_init(struct wds_fixture *f, const char *tag);
void wds_fixture_tear_down(struct wds_fixture *f);

/* Seed a real node.db (production schema + every migration) with
 * chain rows and wallet rows; false on failure. */
bool wds_seed_node_db(const char *dbpath);

/* Seed a valid SQLite source whose wallet_sapling_notes is still the
 * pre-witness 14-column layout. */
bool wds_seed_legacy_node_db(const char *dbpath);

/* Fixture plus a completed, verified extraction into wallet_path. */
bool wds_make_extracted(struct wds_fixture *f, const char *tag,
                        struct wallet_db_extract_report *rep);

/* SHA3-256 over a file's bytes; 0 on success. */
int wds_file_sha3(const char *path, uint8_t out[32]);

/* Count stray <wallet.db>.tmp.* entries in the fixture directory. */
int wds_count_tmp_files(const struct wds_fixture *f);

/* Count rows in one table of a database file (0 for a missing table,
 * -1 on error). */
int64_t wds_count_rows(const char *path, const char *table);

/* First integer (or text) value of a PRAGMA on an open connection. */
int wds_pragma_int(sqlite3 *db, const char *sql);
void wds_pragma_text(sqlite3 *db, const char *sql, char *out, size_t cap);

/* The custody/parity case set implemented in
 * wallet_db_separation_cases.c. */
int wallet_db_separation_cases(void);

/* The slice-2 case set implemented in
 * wallet_db_separation_slice2_cases.c: parity verifier, opt-in
 * separate-wallet resolver and -walletdb mode parsing. */
int wallet_db_separation_slice2_cases(void);

/* Slice 4A: dual-handle routing, unbind, fail-closed bind, cross-db rebuild. */
int wallet_db_separation_slice4a_cases(void);

/* Slice 4B: opt-in separate boot attach, reverse shutdown, fail-closed. */
int wallet_db_separation_slice4b_cases(void);

#endif /* ZCL_TEST_WALLET_DB_SEPARATION_COMMON_H */
