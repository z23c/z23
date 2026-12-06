/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * SPDX-License-Identifier: Apache-2.0
 * Purpose: Apply the node database's additive feature migrations.
 * App-feature schema migrations v67+, split at the E1 file-size ceiling.
 * ar-validate-skip:connection-handle-not-a-row */

#include "models/database.h"
#include "models/database_internal.h"
#include "util/ar_step_readonly.h"

#include <stdio.h>

static bool mesh_capability_v79_present(struct node_db *ndb)
{
    const char *type = NULL;
    return ndb && ndb->open &&
           sqlite3_table_column_metadata(
               ndb->db, NULL, "mesh_capability_grants",
               "target_master_pubkey", &type, NULL, NULL, NULL, NULL) ==
               SQLITE_OK;
}

/* True once fleet_board_posts already carries the v81 `scope` column.
 * ALTER TABLE ... ADD COLUMN has no IF NOT EXISTS form, so without this
 * guard a database that reaches v82+ (a fresh open runs every block up to
 * NODE_DB_SCHEMA_LATEST in one pass) and is later re-migrated from a
 * schema_version stamped back below 81 — exactly what an older-binary
 * rollback / re-upgrade cycle, or this file's own idempotency tests, do —
 * would re-run this ADD COLUMN against a table that already has it and
 * fail with "duplicate column name". */
static bool fleet_board_posts_v81_scope_present(struct node_db *ndb)
{
    const char *type = NULL;
    return ndb && ndb->open &&
           sqlite3_table_column_metadata(
               ndb->db, NULL, "fleet_board_posts",
               "scope", &type, NULL, NULL, NULL, NULL) == SQLITE_OK;
}

/* Inspect the complete key shape before replacing a pre-v83 index. A name
 * owned by another table or an unexpected index is never dropped. */
static bool db_migrate_inspect_scalar(struct node_db *ndb, const char *sql, int *value)
{
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(ndb->db, sql, -1, &stmt, NULL) != SQLITE_OK) return false;
    bool ok = ar_step_checked(stmt, "migration inspect", NULL) == ZCL_STEP_ROW &&
              sqlite3_column_type(stmt, 0) == SQLITE_INTEGER;
    if (ok) *value = sqlite3_column_int(stmt, 0);
    if (ok) ok = ar_step_checked(stmt, "migration inspect end", NULL) == ZCL_STEP_DONE;
    if (sqlite3_finalize(stmt) != SQLITE_OK) ok = false;
    return ok;
}

/* 0 absent, 1 legacy order key, 2 seller/order key, -1 unexpected. */
static bool store_purchases_v83_index(struct node_db *ndb, int *shape)
{
    static const char sql[] =
        "WITH owner AS (SELECT 1 FROM main.sqlite_schema WHERE type='index' "
        "AND name='idx_store_purchases_order' AND tbl_name='store_purchases'), "
        "valid AS (SELECT 1 FROM pragma_index_list('store_purchases','main') "
        "WHERE name='idx_store_purchases_order' AND \"unique\"=1 AND partial=0 AND origin='c'), "
        "keys AS (SELECT * FROM pragma_index_xinfo('idx_store_purchases_order','main') WHERE key=1) "
        "SELECT CASE WHEN NOT EXISTS(SELECT 1 FROM main.sqlite_schema WHERE name='idx_store_purchases_order') THEN 0 "
        "WHEN EXISTS(SELECT 1 FROM owner) AND EXISTS(SELECT 1 FROM valid) AND (SELECT count(*) FROM keys)=1 "
        "AND EXISTS(SELECT 1 FROM keys WHERE seqno=0 AND name='order_id' AND desc=0 AND coll='BINARY') THEN 1 "
        "WHEN EXISTS(SELECT 1 FROM owner) AND EXISTS(SELECT 1 FROM valid) AND (SELECT count(*) FROM keys)=2 "
        "AND EXISTS(SELECT 1 FROM keys WHERE seqno=0 AND name='seller_onion' AND desc=0 AND coll='BINARY') "
        "AND EXISTS(SELECT 1 FROM keys WHERE seqno=1 AND name='order_id' AND desc=0 AND coll='BINARY') THEN 2 ELSE -1 END";
    return db_migrate_inspect_scalar(ndb, sql, shape);
}

static bool store_purchases_v83_column(struct node_db *ndb, int *column)
{
    static const char sql[] =
        "SELECT CASE WHEN NOT EXISTS(SELECT 1 FROM pragma_table_info('store_purchases','main') "
        "WHERE name='seller_onion') THEN 0 "
        "WHEN EXISTS(SELECT 1 FROM pragma_table_info('store_purchases','main') "
        "WHERE name='seller_onion' AND upper(trim(type))='TEXT' AND \"notnull\"=1 "
        "AND dflt_value=char(39)||char(39)) THEN 1 ELSE -1 END";
    return db_migrate_inspect_scalar(ndb, sql, column);
}

/* SQLite identifiers are case-insensitive; preserve a compatible existing cursor. */
static bool db_migrate_board_arrival_column(struct node_db *ndb, int *column)
{
    return db_migrate_inspect_scalar(ndb,
        "SELECT CASE WHEN NOT EXISTS(SELECT 1 FROM pragma_table_xinfo('fleet_board_posts','main') WHERE name='arrival' COLLATE NOCASE) THEN 0 "
        "WHEN EXISTS(SELECT 1 FROM pragma_table_xinfo('fleet_board_posts','main') WHERE name='arrival' COLLATE NOCASE "
        "AND upper(trim(type))='INTEGER' AND \"notnull\"=1 AND dflt_value='0' AND hidden=0) THEN 1 ELSE -1 END", column);
}

/* v82 step 1: rebuild `fleet_board_posts` with `kind` widened to admit 1..64,
 * far past today's 8 known kinds (through `agents`), so a future kind never
 * forces another one-way table rebuild. The C layer stays the real gate: rows
 * outside the known enum are still refused before they ever reach SQL by
 * fleet_board_post_validate()'s FLEET_BOARD_ERR_KIND check. SQLite cannot
 * widen an existing CHECK constraint with ALTER TABLE, so this creates a
 * sibling table with the exact v80/v81 columns and constraints, copies every
 * row, then swaps it in under the old name. */
static int db_migrate_v82_rebuild_table(struct node_db *ndb)
{
    int arrival = 0;
    if (!db_migrate_board_arrival_column(ndb, &arrival) || arrival < 0)
        LOG_ERR("db", "migrate v82: incompatible arrival column");
    if (!node_db_exec(ndb,
            "CREATE TABLE fleet_board_posts_v82("
            "id BLOB PRIMARY KEY CHECK(length(id)=32),"
            "seq INTEGER NOT NULL,"
            "kind INTEGER NOT NULL CHECK(kind BETWEEN 1 AND 64),"
            "created_at INTEGER NOT NULL CHECK(created_at>0),"
            "ttl INTEGER NOT NULL CHECK(ttl BETWEEN 1 AND 2592000),"
            "expires_at INTEGER NOT NULL CHECK(expires_at>created_at),"
            "ref BLOB NOT NULL CHECK(length(ref)=32),"
            "host_pubkey BLOB NOT NULL CHECK(length(host_pubkey)=32),"
            "agent TEXT NOT NULL CHECK(length(agent)<=64),"
            "slug TEXT NOT NULL CHECK(length(slug)<=64),"
            "title TEXT NOT NULL CHECK(length(title)<=128),"
            "supersedes BLOB NOT NULL CHECK(length(supersedes)=32),"
            "receipt TEXT NOT NULL CHECK(length(receipt)<=256),"
            "text TEXT NOT NULL CHECK(length(text) BETWEEN 1 AND 16384),"
            "body_bytes INTEGER NOT NULL CHECK(body_bytes BETWEEN 1 AND 17408),"
            "signature BLOB NOT NULL CHECK(length(signature)=64),"
            "chain_prev BLOB NOT NULL CHECK(length(chain_prev)=32),"
            "chain_hash BLOB NOT NULL CHECK(length(chain_hash)=32),"
            "received_at INTEGER NOT NULL CHECK(received_at>=0),"
            "scope INTEGER NOT NULL DEFAULT 0 CHECK(scope BETWEEN 0 AND 2),"
            "room TEXT NOT NULL DEFAULT '' CHECK(length(room)<=32))"))
        LOG_ERR("db", "migrate v82: agents-kind table rebuild failed");
    if (arrival == 1 && !node_db_exec(ndb,
            "ALTER TABLE fleet_board_posts_v82 ADD COLUMN arrival INTEGER "
            "NOT NULL DEFAULT 0 CHECK(arrival>=0)"))
        LOG_ERR("db", "migrate v82: board arrival preservation failed");
#define BOARD_V82_COLUMNS "id,seq,kind,created_at,ttl,expires_at,ref,host_pubkey," \
    "agent,slug,title,supersedes,receipt,text,body_bytes,signature," \
    "chain_prev,chain_hash,received_at,scope,room"
    const char *copy = arrival == 1
        ? "INSERT INTO fleet_board_posts_v82 SELECT " BOARD_V82_COLUMNS ",arrival FROM fleet_board_posts"
        : "INSERT INTO fleet_board_posts_v82 SELECT " BOARD_V82_COLUMNS " FROM fleet_board_posts";
#undef BOARD_V82_COLUMNS
    if (!node_db_exec(ndb, copy))
        LOG_ERR("db", "migrate v82: agents-kind row copy failed");
    if (!node_db_exec(ndb, "DROP TABLE fleet_board_posts"))
        LOG_ERR("db", "migrate v82: old board table drop failed");
    if (!node_db_exec(ndb,
            "ALTER TABLE fleet_board_posts_v82 RENAME TO fleet_board_posts"))
        LOG_ERR("db", "migrate v82: board table rename failed");
    return 0;
}

/* v82 step 2: every index the rebuilt table (still) needs — the same five
 * v80/v81 gave it, since `CREATE TABLE` never carries indexes over. */
static int db_migrate_v82_agents_kind(struct node_db *ndb)
{
    if (db_migrate_v82_rebuild_table(ndb) < 0) return -1;
    if (!node_db_exec(ndb,
            "CREATE UNIQUE INDEX idx_fleet_board_seq "
            "ON fleet_board_posts(seq)"))
        LOG_ERR("db", "migrate v82: board seq index failed");
    if (!node_db_exec(ndb,
            "CREATE INDEX idx_fleet_board_created "
            "ON fleet_board_posts(created_at DESC,id)"))
        LOG_ERR("db", "migrate v82: board created index failed");
    if (!node_db_exec(ndb,
            "CREATE INDEX idx_fleet_board_ref "
            "ON fleet_board_posts(ref,kind)"))
        LOG_ERR("db", "migrate v82: board ref index failed");
    if (!node_db_exec(ndb,
            "CREATE INDEX idx_fleet_board_slug "
            "ON fleet_board_posts(slug,created_at DESC,id)"))
        LOG_ERR("db", "migrate v82: board slug index failed");
    if (!node_db_exec(ndb,
            "CREATE INDEX idx_fleet_board_room "
            "ON fleet_board_posts(room,created_at DESC,id)"))
        LOG_ERR("db", "migrate v82: board room index failed");
    if (!node_db_exec(ndb,
            "INSERT OR IGNORE INTO schema_migrations(version) VALUES('082')"))
        LOG_ERR("db", "migrate v82: migration stamp failed");
    return 0;
}

/* The table swap, indexes and version markers commit together. */
static int db_migrate_step_82(struct node_db *ndb, int *current_ver,
                              int *applied, int floor_ver)
{
    if (*current_ver >= 82) return 0;
    if (!node_db_begin(ndb)) LOG_ERR("db", "migrate v82: cannot begin");
    bool ok = db_migrate_v82_agents_kind(ndb) == 0;
    int32_t version = 82, compat_floor = floor_ver;
    if (ok) ok = node_db_state_set(ndb, "schema_version", &version, sizeof(version)) &&
                 node_db_state_set(ndb, "schema_compat_floor", &compat_floor, sizeof(compat_floor));
    if (ok) ok = node_db_commit(ndb);
    if (!ok) {
        if (!node_db_rollback(ndb)) LOG_ERROR("db", "migrate v82: rollback failed");
        LOG_ERR("db", "migrate v82: board rebuild or stamp failed");
    }
    *current_ver = 82;
    (*applied)++;
    return 0;
}

/* v83: the buyer-side store purchase records WHICH merchant it is owed by.
 * seller_onion is empty for this node's own store (every pre-v83 row) and
 * carries the seller's v3 onion address for a remote purchase placed over
 * Tor (the C5 onion buy). Merchant order ids are per-merchant sequences —
 * two sellers hand out the same id — so the idempotence uniqueness moves
 * from order_id alone to (seller_onion, order_id); the constant default
 * backfills every existing row into the local seller's scope. ADD COLUMN
 * plus an index swap is enough: no CHECK widening, no table rebuild. The
 * index shape is checked on retry even when the column already exists.
 *
 * Wraps its own `current_ver < 83` check, same reasoning as
 * db_migrate_step_82 above — and keeps the caller under its pinned
 * cyclomatic complexity. */
static bool store_purchases_v83_repair_index(struct node_db *ndb)
{
    int shape = -1;
    if (!store_purchases_v83_index(ndb, &shape) || shape < 0) return false;
    if (shape == 2) return true;
    if (shape == 1 && !node_db_exec(ndb, "DROP INDEX main.idx_store_purchases_order")) return false;
    return node_db_exec(ndb,
        "CREATE UNIQUE INDEX main.idx_store_purchases_order ON store_purchases(seller_onion,order_id)");
}

static bool store_purchases_v83_apply(struct node_db *ndb, int floor)
{
    int column = 0, order_column = 0;
    bool ok = db_migrate_inspect_scalar(ndb,
        "SELECT count(*) FROM pragma_table_xinfo('store_purchases','main') WHERE name='order_id' "
        "AND upper(trim(type))='INTEGER' AND \"notnull\"=1 AND hidden=0", &order_column) && order_column == 1;
    if (ok) ok = store_purchases_v83_column(ndb, &column) && column >= 0;
    if (ok && column == 0) ok = node_db_exec(ndb,
        "ALTER TABLE main.store_purchases ADD COLUMN seller_onion TEXT "
        "NOT NULL DEFAULT '' CHECK(length(seller_onion)<=62)");
    int nulls = 0;
    if (ok) ok = db_migrate_inspect_scalar(ndb,
        "SELECT EXISTS(SELECT 1 FROM main.store_purchases WHERE seller_onion IS NULL OR order_id IS NULL)", &nulls) && nulls == 0;
    if (ok) ok = store_purchases_v83_repair_index(ndb);
    if (ok) ok = node_db_exec(ndb, "INSERT OR IGNORE INTO schema_migrations(version) VALUES('083')");
    int32_t version = 83, compat_floor = floor;
    if (ok) ok = node_db_state_set(ndb, "schema_version", &version, sizeof(version)) &&
                 node_db_state_set(ndb, "schema_compat_floor", &compat_floor, sizeof(compat_floor));
    return ok;
}

/* The apply callback writes its markers inside this owned transaction. */
static int db_migrate_owned_step(struct node_db *ndb, int *current_ver,
                                 int floor_ver, int *applied, int target,
                                 bool (*apply)(struct node_db *, int))
{
    if (*current_ver >= target) return 0;
    if (!node_db_begin(ndb)) LOG_ERR("db", "migrate v%d: cannot begin", target);
    bool ok = apply(ndb, floor_ver);
    if (ok) ok = node_db_commit(ndb);
    if (!ok) {
        if (!node_db_rollback(ndb)) LOG_ERROR("db", "migrate v%d: rollback failed", target);
        LOG_ERR("db", "migrate v%d: schema step failed", target);
    }
    *current_ver = target;
    (*applied)++;
    return 0;
}

/* Classify existing cursor values before repairing an interrupted backfill. */
static bool db_migrate_v84_arrivals(struct node_db *ndb, int *state)
{
    static const char sql[] =
        "SELECT CASE WHEN EXISTS(SELECT 1 FROM main.fleet_board_posts "
        "WHERE typeof(arrival)<>'integer' OR arrival<0) THEN -1 "
        "WHEN EXISTS(SELECT 1 FROM main.fleet_board_posts WHERE arrival=0) "
        "AND EXISTS(SELECT 1 FROM main.fleet_board_posts WHERE arrival>0) THEN -1 "
        "WHEN EXISTS(SELECT 1 FROM main.fleet_board_posts WHERE arrival=0) "
        "AND (EXISTS(SELECT 1 FROM main.fleet_board_posts WHERE typeof(seq)<>'integer' OR seq<=0) "
        "OR EXISTS(SELECT seq FROM main.fleet_board_posts GROUP BY seq HAVING count(*)>1)) THEN -1 "
        "WHEN EXISTS(SELECT 1 FROM main.fleet_board_posts WHERE arrival=0) THEN 1 ELSE 0 END";
    return db_migrate_inspect_scalar(ndb, sql, state);
}

/* 0 absent, 1 expected unique arrival index, -1 incompatible. */
static bool db_migrate_v84_index(struct node_db *ndb, int *state)
{
    static const char sql[] =
        "WITH owner AS (SELECT 1 FROM main.sqlite_schema WHERE type='index' "
        "AND name='idx_fleet_board_arrival' COLLATE NOCASE AND tbl_name='fleet_board_posts'), "
        "valid AS (SELECT 1 FROM pragma_index_list('fleet_board_posts','main') "
        "WHERE name='idx_fleet_board_arrival' COLLATE NOCASE AND \"unique\"=1 AND partial=0 AND origin='c'), "
        "keys AS (SELECT * FROM pragma_index_xinfo('idx_fleet_board_arrival','main') WHERE key=1) "
        "SELECT CASE WHEN NOT EXISTS(SELECT 1 FROM main.sqlite_schema WHERE name='idx_fleet_board_arrival' COLLATE NOCASE) THEN 0 "
        "WHEN EXISTS(SELECT 1 FROM owner) AND EXISTS(SELECT 1 FROM valid) AND (SELECT count(*) FROM keys)=1 "
        "AND EXISTS(SELECT 1 FROM keys WHERE seqno=0 AND name='arrival' COLLATE NOCASE AND desc=0 AND coll='BINARY') "
        "THEN 1 ELSE -1 END";
    return db_migrate_inspect_scalar(ndb, sql, state);
}

/* Recheck after UPDATE: a trigger may suppress a row without an SQL error. */
static bool db_migrate_v84_backfill(struct node_db *ndb)
{
    int state = 0;
    if (!db_migrate_v84_arrivals(ndb, &state) || state < 0) return false;
    if (state == 0) return true;
    int triggers = 0;
    if (!db_migrate_inspect_scalar(ndb,
            "SELECT EXISTS(SELECT 1 FROM main.sqlite_schema WHERE type='trigger' AND tbl_name='fleet_board_posts' COLLATE NOCASE "
            "UNION ALL SELECT 1 FROM sqlite_temp_schema WHERE type='trigger' AND tbl_name='fleet_board_posts' COLLATE NOCASE)",
            &triggers) || triggers != 0) return false;
    if (!node_db_exec(ndb, "UPDATE main.fleet_board_posts SET arrival=seq")) return false;
    return db_migrate_v84_arrivals(ndb, &state) && state == 0;
}

static bool db_migrate_v84_apply(struct node_db *ndb, int floor)
{
    int column = 0, index = 0;
    bool ok = db_migrate_board_arrival_column(ndb, &column) && column >= 0;
    if (ok && column == 0) ok = node_db_exec(ndb,
        "ALTER TABLE main.fleet_board_posts ADD COLUMN arrival INTEGER NOT NULL DEFAULT 0 CHECK(arrival>=0)");
    if (ok) ok = db_migrate_v84_index(ndb, &index) && index >= 0;
    if (ok) ok = db_migrate_v84_backfill(ndb);
    if (ok && index == 0) ok = node_db_exec(ndb,
        "CREATE UNIQUE INDEX main.idx_fleet_board_arrival ON fleet_board_posts(arrival)");
    if (ok) ok = node_db_exec(ndb, "INSERT OR IGNORE INTO schema_migrations(version) VALUES('084')");
    int32_t version = 84, compat_floor = floor;
    if (ok) ok = node_db_state_set(ndb, "schema_version", &version, sizeof(version)) &&
                 node_db_state_set(ndb, "schema_compat_floor", &compat_floor, sizeof(compat_floor));
    return ok;
}

/* v85 adds only a pointer to the latest issuer checkpoint. Immutable proof
 * objects stay in CAS. The guard permits retry after an interrupted ALTER;
 * triggers prevent a stale worker write from erasing or rebinding a live
 * head. Older readers can ignore this additive column. */
static int db_migrate_step_85(struct node_db *ndb, int *current_ver,
                              int *floor_ver, int *applied)
{
    if (*current_ver >= 85) return 0;
    const char *type = NULL;
    bool present = sqlite3_table_column_metadata(
        ndb->db, NULL, "build_workers", "proof_checkpoint_head_sha3",
        &type, NULL, NULL, NULL, NULL) == SQLITE_OK;
    if (!present && !node_db_exec(ndb,
            "ALTER TABLE build_workers ADD COLUMN "
            "proof_checkpoint_head_sha3 TEXT NOT NULL DEFAULT '' "
            "CHECK(length(proof_checkpoint_head_sha3)=0 OR "
            "(length(proof_checkpoint_head_sha3)=64 AND "
            "proof_checkpoint_head_sha3 NOT GLOB '*[^0-9a-f]*'))"))
        LOG_RETURN(-1, "db", "migrate v85: proof head column failed");
    if (!node_db_exec(ndb,
            "CREATE TRIGGER IF NOT EXISTS trg_build_worker_proof_head_signer "
            "BEFORE UPDATE OF signer_pubkey ON build_workers "
            "WHEN OLD.proof_checkpoint_head_sha3<>'' AND "
            "NEW.signer_pubkey<>OLD.signer_pubkey "
            "BEGIN SELECT RAISE(ABORT,'proof checkpoint signer changed'); END"))
        LOG_RETURN(-1, "db", "migrate v85: signer guard failed");
    if (!node_db_exec(ndb,
            "CREATE TRIGGER IF NOT EXISTS trg_build_worker_proof_head_delete "
            "BEFORE DELETE ON build_workers "
            "WHEN OLD.proof_checkpoint_head_sha3<>'' "
            "BEGIN SELECT RAISE(ABORT,'proof checkpoint head deleted'); END"))
        LOG_RETURN(-1, "db", "migrate v85: delete guard failed");
    if (!node_db_exec(ndb,
            "CREATE TRIGGER IF NOT EXISTS trg_build_worker_proof_head_clear "
            "BEFORE UPDATE OF proof_checkpoint_head_sha3 ON build_workers "
            "WHEN OLD.proof_checkpoint_head_sha3<>'' AND "
            "NEW.proof_checkpoint_head_sha3='' "
            "BEGIN SELECT RAISE(ABORT,'proof checkpoint head cleared'); END"))
        LOG_RETURN(-1, "db", "migrate v85: clear guard failed");
    if (!node_db_exec(ndb,
            "INSERT OR IGNORE INTO schema_migrations(version) VALUES('085')"))
        LOG_RETURN(-1, "db", "migrate v85: migration stamp failed");
    DB_MIGRATE_PERSIST_VERSION_FLOOR(ndb, 85, *floor_ver);
    *current_ver = 85;
    (*applied)++;
    return 0;
}

/* v69: new async events bind the candidate source root directly. Existing
 * v68 rows retain their v1 event roots and an empty source; the next
 * append upgrades that chain to the v2 root domain.
 *
 * Wraps its own `current_ver < 69` check and backup-guard failure handling
 * (same pattern as db_migrate_step_82 below) so the caller's own pinned
 * cyclomatic complexity never has to carry this version gate, or the
 * backup guard's branch, as its own. Returns 0 on skip/success, or
 * DB_MIGRATE_BACKUP_FAILED_PROPAGATE (see database_internal.h) if the
 * pre-migration backup refused. */
static int db_migrate_step_69(struct node_db *ndb, int *current_ver,
                              int *floor_ver, int *applied)
{
    if (*current_ver >= 69) return 0;
    if (!node_db_backup_before_breaking_migration(ndb, *current_ver))
        return DB_MIGRATE_BACKUP_FAILED_PROPAGATE;
    if (!node_db_exec(ndb,
            "CREATE TABLE build_proof_events_v69("
            "event_root TEXT NOT NULL UNIQUE CHECK(length(event_root)=64),"
            "prior_event_root TEXT NOT NULL DEFAULT '' "
            "CHECK(length(prior_event_root) IN (0,64)),"
            "action_id TEXT NOT NULL REFERENCES build_actions(action_id) "
            "ON DELETE CASCADE CHECK(length(action_id)=64),"
            "source_root_sha3 TEXT NOT NULL DEFAULT '' "
            "CHECK(length(source_root_sha3) IN (0,64)),"
            "task_root_sha3 TEXT NOT NULL CHECK(length(task_root_sha3)=64),"
            "candidate_root_sha3 TEXT NOT NULL CHECK(length(candidate_root_sha3)=64),"
            "proof_policy_root_sha3 TEXT NOT NULL CHECK(length(proof_policy_root_sha3)=64),"
            "context_root_sha3 TEXT NOT NULL DEFAULT '' "
            "CHECK(length(context_root_sha3) IN (0,64)),"
            "receipt_root_sha3 TEXT NOT NULL DEFAULT '' "
            "CHECK(length(receipt_root_sha3) IN (0,64)),"
            "workspace TEXT NOT NULL CHECK(length(workspace) BETWEEN 1 AND 4095),"
            "state TEXT NOT NULL CHECK(state IN ('REQUESTED','PEER_DISCOVERED',"
            "'CONTEXT_READY','RUNNING','REMOTE_GREEN','REMOTE_RED',"
            "'RECEIPT_VERIFIED','REPRODUCED','SUPERSEDED',"
            "'READY_FOR_ACCEPTANCE')),"
            "peer_id INTEGER NOT NULL CHECK(peer_id>=0),"
            "request_id BLOB NOT NULL CHECK(length(request_id)=8),"
            "deadline_at INTEGER NOT NULL CHECK(deadline_at>=0),"
            "elapsed_us INTEGER NOT NULL CHECK(elapsed_us>=0),"
            "created_at INTEGER NOT NULL CHECK(created_at>0))"))
        LOG_ERR("db", "migrate v69: replacement table failed");
    if (!node_db_exec(ndb,
            "INSERT INTO build_proof_events_v69 "
            "(event_root,prior_event_root,action_id,source_root_sha3,"
            "task_root_sha3,candidate_root_sha3,proof_policy_root_sha3,"
            "context_root_sha3,receipt_root_sha3,workspace,state,peer_id,"
            "request_id,deadline_at,elapsed_us,created_at) SELECT "
            "event_root,prior_event_root,action_id,'',task_root_sha3,"
            "candidate_root_sha3,proof_policy_root_sha3,context_root_sha3,"
            "receipt_root_sha3,workspace,state,peer_id,request_id,"
            "deadline_at,elapsed_us,created_at FROM build_proof_events"))
        LOG_ERR("db", "migrate v69: event copy failed");
    if (!node_db_exec(ndb, "DROP TABLE build_proof_events"))
        LOG_ERR("db", "migrate v69: prior table drop failed");
    if (!node_db_exec(ndb,
            "ALTER TABLE build_proof_events_v69 RENAME TO build_proof_events"))
        LOG_ERR("db", "migrate v69: table rename failed");
    if (!node_db_exec(ndb,
            "CREATE INDEX idx_build_proof_events_action ON "
            "build_proof_events(action_id,created_at,event_root)"))
        LOG_ERR("db", "migrate v69: action index failed");
    if (!node_db_exec(ndb,
            "CREATE INDEX idx_build_proof_events_task ON "
            "build_proof_events(task_root_sha3,created_at)"))
        LOG_ERR("db", "migrate v69: task index failed");
    if (!node_db_exec(ndb,
            "CREATE UNIQUE INDEX idx_build_proof_events_one_successor "
            "ON build_proof_events(prior_event_root) "
            "WHERE prior_event_root<>''"))
        LOG_ERR("db", "migrate v69: chain index failed");
    if (!node_db_exec(ndb,
            "INSERT OR IGNORE INTO schema_migrations(version) "
            "VALUES('069')"))
        LOG_ERR("db", "migrate v69: migration stamp failed");
    *floor_ver = 69; /* BREAKING: build_proof_events source-root rebuild */
    DB_MIGRATE_PERSIST_VERSION_FLOOR(ndb, 69, *floor_ver);
    *current_ver = 69;
    (*applied)++;
    return 0;
}

/* v75: an in-flight Yardsale confirmation is durable before its outbound
 * accept can leave the node. ARMING is intentionally sticky across an
 * uncertain process exit, preventing automatic replay.
 *
 * Wraps its own `current_ver < 75` check, same reasoning as
 * db_migrate_step_69 above. */
static int db_migrate_step_75(struct node_db *ndb, int *current_ver,
                              int *floor_ver, int *applied)
{
    if (*current_ver >= 75) return 0;
    if (!node_db_backup_before_breaking_migration(ndb, *current_ver))
        return DB_MIGRATE_BACKUP_FAILED_PROPAGATE;
    if (!node_db_exec(ndb,
            "CREATE TABLE yardsale_plans_v75("
            "plan_root TEXT PRIMARY KEY CHECK(length(plan_root)=64),"
            "kind TEXT NOT NULL CHECK(kind IN ('arm','buy')),"
            "request_hash TEXT NOT NULL UNIQUE CHECK(length(request_hash)=64),"
            "payload_hex TEXT NOT NULL,result TEXT NOT NULL,"
            "state TEXT NOT NULL CHECK(state IN "
            "('PLANNED','ARMING','COMMITTED','EXPIRED')),"
            "expires_unix INTEGER NOT NULL CHECK(expires_unix>0),"
            "created_at INTEGER NOT NULL)"))
        LOG_ERR("db", "migrate v75: replacement table failed");
    if (!node_db_exec(ndb,
            "INSERT INTO yardsale_plans_v75 SELECT * FROM yardsale_plans"))
        LOG_ERR("db", "migrate v75: plan copy failed");
    if (!node_db_exec(ndb, "DROP TABLE yardsale_plans"))
        LOG_ERR("db", "migrate v75: prior table drop failed");
    if (!node_db_exec(ndb,
            "ALTER TABLE yardsale_plans_v75 RENAME TO yardsale_plans"))
        LOG_ERR("db", "migrate v75: replacement rename failed");
    if (!node_db_exec(ndb,
            "INSERT OR IGNORE INTO schema_migrations(version) "
            "VALUES('075')"))
        LOG_ERR("db", "migrate v75: migration stamp failed");
    *floor_ver = 75; /* BREAKING: yardsale_plans state-CHECK rebuild */
    DB_MIGRATE_PERSIST_VERSION_FLOOR(ndb, 75, *floor_ver);
    *current_ver = 75;
    (*applied)++;
    return 0;
}

/* v79: v78 grants never named the receiving machine and consumed at offer
 * time, so they cannot safely cross the transport boundary. Preserve them
 * in a retired audit table and create fail-closed v2 authority with
 * canonical sealed geometry and resumable claims. A fresh baseline already
 * has the v79 shape and skips replacement.
 *
 * Wraps its own `current_ver < 79` check, same reasoning as
 * db_migrate_step_69 above. */
static int db_migrate_step_79(struct node_db *ndb, int *current_ver,
                              int *floor_ver, int *applied)
{
    if (*current_ver >= 79) return 0;
    if (!mesh_capability_v79_present(ndb)) {
        if (!node_db_backup_before_breaking_migration(ndb, *current_ver))
            return DB_MIGRATE_BACKUP_FAILED_PROPAGATE;
        if (!node_db_exec(ndb,
                "DROP INDEX IF EXISTS "
                "idx_mesh_capability_grants_pairing_state"))
            LOG_ERR("db", "migrate v79: prior grant index drop failed");
        if (!node_db_exec(ndb,
                "ALTER TABLE mesh_capability_grants RENAME TO "
                "mesh_capability_grants_v78_retired"))
            LOG_ERR("db", "migrate v79: prior grant retirement failed");
        if (!node_db_exec(ndb,
                "CREATE TABLE mesh_capability_grants("
                "grant_id TEXT PRIMARY KEY CHECK(length(grant_id)=64),"
                "pairing_id TEXT NOT NULL REFERENCES mesh_pairings(pairing_id) "
                "ON DELETE CASCADE CHECK(length(pairing_id)=64),"
                "target_master_pubkey BLOB NOT NULL CHECK(length(target_master_pubkey)=32),"
                "target_noise_static BLOB NOT NULL CHECK(length(target_noise_static)=32),"
                "operation INTEGER NOT NULL CHECK(operation=1),"
                "plaintext_root BLOB NOT NULL CHECK(length(plaintext_root)=32),"
                "ciphertext_root BLOB NOT NULL CHECK(length(ciphertext_root)=32),"
                "object_size_bytes INTEGER NOT NULL CHECK(object_size_bytes BETWEEN 1 AND 1073741824),"
                "ciphertext_size_bytes INTEGER NOT NULL CHECK(ciphertext_size_bytes<=2147483648),"
                "storage_limit_bytes INTEGER NOT NULL CHECK(storage_limit_bytes>=ciphertext_size_bytes+object_size_bytes AND storage_limit_bytes<=3221225472),"
                "transfer_limit_bytes INTEGER NOT NULL CHECK(transfer_limit_bytes>=ciphertext_size_bytes AND transfer_limit_bytes<=2147483648),"
                "max_chunk_bytes INTEGER NOT NULL CHECK(max_chunk_bytes=65536),"
                "chunk_count INTEGER NOT NULL CHECK(chunk_count BETWEEN 1 AND 16389),"
                "wall_limit_seconds INTEGER NOT NULL CHECK(wall_limit_seconds BETWEEN 1 AND 600),"
                "nonce BLOB NOT NULL CHECK(length(nonce)=32),"
                "deny_mask INTEGER NOT NULL CHECK(deny_mask=255),"
                "issued_at INTEGER NOT NULL CHECK(issued_at>0),"
                "not_before INTEGER NOT NULL CHECK(not_before>=issued_at),"
                "expires_at INTEGER NOT NULL CHECK(expires_at>not_before AND expires_at-issued_at<=2592000),"
                "transfer_id BLOB NOT NULL DEFAULT X'' CHECK(length(transfer_id) IN (0,32)),"
                "claimed_at INTEGER NOT NULL DEFAULT 0 CHECK(claimed_at>=0),"
                "consumed_at INTEGER NOT NULL DEFAULT 0 CHECK(consumed_at>=0),"
                "revoked_at INTEGER NOT NULL DEFAULT 0 CHECK(revoked_at=0 OR revoked_at>=issued_at),"
                "revocation_generation INTEGER NOT NULL DEFAULT 0 CHECK((revoked_at=0 AND revocation_generation=0) OR (revoked_at>0 AND revocation_generation>0)),"
                "CHECK(chunk_count=(object_size_bytes+65519)/65520),"
                "CHECK(ciphertext_size_bytes=object_size_bytes+16*chunk_count),"
                "CHECK((claimed_at=0 AND length(transfer_id)=0 AND consumed_at=0) OR (claimed_at>=not_before AND claimed_at<expires_at AND length(transfer_id)=32 AND (consumed_at=0 OR (consumed_at>=claimed_at AND consumed_at<expires_at)))))"))
            LOG_ERR("db", "migrate v79: corrected grants table failed");
    }
    if (!node_db_exec(ndb,
            "CREATE INDEX IF NOT EXISTS "
            "idx_mesh_capability_grants_pairing_state ON "
            "mesh_capability_grants(pairing_id,revoked_at,consumed_at,expires_at)"))
        LOG_ERR("db", "migrate v79: grant state index failed");
    if (!node_db_exec(ndb,
            "INSERT OR IGNORE INTO schema_migrations(version) "
            "VALUES('079')"))
        LOG_ERR("db", "migrate v79: migration stamp failed");
    *floor_ver = 79; /* BREAKING: mesh_capability_grants v2 rebuild */
    DB_MIGRATE_PERSIST_VERSION_FLOOR(ndb, 79, *floor_ver);
    *current_ver = 79;
    (*applied)++;
    return 0;
}

/* v81: every board row carries the scope its post was signed with — a
 * public room any node key may post to, or fleet-private — and the public
 * room's name. Rows written before scopes existed were gossiped to the
 * whole network, so they migrate to scope 0 (legacy-public) with an empty
 * room, which is exactly what their v1 signatures still commit to. The
 * bounds mirror the signed wire bounds, so a row that could not have been
 * a valid scoped post cannot exist here either. A fresh baseline already
 * has the v81 shape and skips the ADD COLUMNs (see
 * fleet_board_posts_v81_scope_present() above).
 *
 * Wraps its own `current_ver < 81` check, same reasoning as
 * db_migrate_step_69 above. */
static int db_migrate_step_81(struct node_db *ndb, int *current_ver,
                              int *floor_ver, int *applied)
{
    if (*current_ver >= 81) return 0;
    if (!fleet_board_posts_v81_scope_present(ndb)) {
        if (!node_db_exec(ndb,
                "ALTER TABLE fleet_board_posts ADD COLUMN "
                "scope INTEGER NOT NULL DEFAULT 0 "
                "CHECK(scope BETWEEN 0 AND 2)"))
            LOG_ERR("db", "migrate v81: board scope column failed");
        if (!node_db_exec(ndb,
                "ALTER TABLE fleet_board_posts ADD COLUMN "
                "room TEXT NOT NULL DEFAULT '' "
                "CHECK(length(room)<=32)"))
            LOG_ERR("db", "migrate v81: board room column failed");
    }
    if (!node_db_exec(ndb,
            "CREATE INDEX IF NOT EXISTS idx_fleet_board_room "
            "ON fleet_board_posts(room,created_at DESC,id)"))
        LOG_ERR("db", "migrate v81: board room index failed");
    if (!node_db_exec(ndb,
            "INSERT OR IGNORE INTO schema_migrations(version) "
            "VALUES('081')"))
        LOG_ERR("db", "migrate v81: migration stamp failed");
    DB_MIGRATE_PERSIST_VERSION_FLOOR(ndb, 81, *floor_ver);
    *current_ver = 81;
    (*applied)++;
    return 0;
}

/* v86 keeps only the exact signed bytes of one unfinished issuer publication.
 * CAS remains the immutable proof history; these two fields are cleared in
 * the same statement that advances the existing checkpoint head. */
static int db_migrate_step_86(struct node_db *ndb, int *current_ver,
                              int *floor_ver, int *applied)
{
    if (*current_ver >= 86) return 0;
    const char *type = NULL;
    if (sqlite3_table_column_metadata(ndb->db, NULL, "build_workers",
            "proof_pending_ticket_wire", &type, NULL, NULL, NULL, NULL) !=
        SQLITE_OK && !node_db_exec(ndb,
            "ALTER TABLE build_workers ADD COLUMN proof_pending_ticket_wire BLOB"))
        LOG_RETURN(-1, "db", "migrate v86: pending ticket column failed");
    if (sqlite3_table_column_metadata(ndb->db, NULL, "build_workers",
            "proof_pending_checkpoint_wire", &type, NULL, NULL, NULL, NULL) !=
        SQLITE_OK && !node_db_exec(ndb,
            "ALTER TABLE build_workers ADD COLUMN proof_pending_checkpoint_wire BLOB"))
        LOG_RETURN(-1, "db", "migrate v86: pending checkpoint column failed");
    if (!node_db_exec(ndb,
            "CREATE TRIGGER IF NOT EXISTS trg_build_worker_proof_pending_shape "
            "BEFORE UPDATE OF proof_pending_ticket_wire,"
            "proof_pending_checkpoint_wire ON build_workers "
            "WHEN (NEW.proof_pending_ticket_wire IS NULL)<>"
            "(NEW.proof_pending_checkpoint_wire IS NULL) OR "
            "(NEW.proof_pending_ticket_wire IS NOT NULL AND "
            "(length(NEW.proof_pending_ticket_wire)<>360 OR "
            "length(NEW.proof_pending_checkpoint_wire)<>224)) "
            "BEGIN SELECT RAISE(ABORT,'proof pending wire shape'); END"))
        LOG_RETURN(-1, "db", "migrate v86: pending shape guard failed");
    if (!node_db_exec(ndb,
            "CREATE TRIGGER IF NOT EXISTS trg_build_worker_proof_pending_insert "
            "BEFORE INSERT ON build_workers "
            "WHEN NEW.proof_pending_ticket_wire IS NOT NULL OR "
            "NEW.proof_pending_checkpoint_wire IS NOT NULL "
            "BEGIN SELECT RAISE(ABORT,'proof pending requires staging'); END"))
        LOG_RETURN(-1, "db", "migrate v86: pending insert guard failed");
    if (!node_db_exec(ndb,
            "CREATE TRIGGER IF NOT EXISTS trg_build_worker_proof_pending_immutable "
            "BEFORE UPDATE OF proof_pending_ticket_wire,"
            "proof_pending_checkpoint_wire ON build_workers "
            "WHEN OLD.proof_pending_ticket_wire IS NOT NULL AND NOT "
            "(NEW.proof_pending_ticket_wire IS NULL AND "
            "NEW.proof_pending_checkpoint_wire IS NULL AND "
            "NEW.proof_checkpoint_head_sha3<>OLD.proof_checkpoint_head_sha3) "
            "BEGIN SELECT RAISE(ABORT,'proof pending replaced'); END"))
        LOG_RETURN(-1, "db", "migrate v86: pending immutable guard failed");
    if (!node_db_exec(ndb,
            "CREATE TRIGGER IF NOT EXISTS trg_build_worker_proof_pending_signer "
            "BEFORE UPDATE OF signer_pubkey ON build_workers "
            "WHEN OLD.proof_pending_ticket_wire IS NOT NULL AND "
            "NEW.signer_pubkey<>OLD.signer_pubkey "
            "BEGIN SELECT RAISE(ABORT,'proof pending signer changed'); END"))
        LOG_RETURN(-1, "db", "migrate v86: pending signer guard failed");
    if (!node_db_exec(ndb,
            "CREATE TRIGGER IF NOT EXISTS trg_build_worker_proof_pending_delete "
            "BEFORE DELETE ON build_workers "
            "WHEN OLD.proof_pending_ticket_wire IS NOT NULL "
            "BEGIN SELECT RAISE(ABORT,'proof pending deleted'); END"))
        LOG_RETURN(-1, "db", "migrate v86: pending delete guard failed");
    if (!node_db_exec(ndb,
            "CREATE TRIGGER IF NOT EXISTS trg_build_worker_proof_pending_head "
            "BEFORE UPDATE OF proof_checkpoint_head_sha3 ON build_workers "
            "WHEN OLD.proof_pending_ticket_wire IS NOT NULL AND "
            "(NEW.proof_pending_ticket_wire IS NOT NULL OR "
            "NEW.proof_pending_checkpoint_wire IS NOT NULL) "
            "BEGIN SELECT RAISE(ABORT,'proof pending head changed'); END"))
        LOG_RETURN(-1, "db", "migrate v86: pending head guard failed");
    if (!node_db_exec(ndb,
            "INSERT OR IGNORE INTO schema_migrations(version) VALUES('086')"))
        LOG_RETURN(-1, "db", "migrate v86: migration stamp failed");
    DB_MIGRATE_PERSIST_VERSION_FLOOR(ndb, 86, *floor_ver);
    *current_ver = 86;
    (*applied)++;
    return 0;
}

/* Additive single-statement steps (indexes, new rebuildable tables) preserve
 * the compatibility floor and commit DDL, ledger and markers atomically. */
static int db_migrate_additive_sql(struct node_db *ndb, int *current_ver,
                                   int *floor_ver, int *applied, int version,
                                   const char *add_sql, const char *stamp_sql)
{
    if (*current_ver >= version) return 0;
    bool txn_owned = node_db_begin(ndb);
    if (!txn_owned && sqlite3_get_autocommit(ndb->db))
        LOG_RETURN(-1, "db", "migrate v%d: additive transaction begin failed",
                   version);
    int32_t schema_version = (int32_t)version;
    int32_t compat_floor = (int32_t)*floor_ver;
    bool ok = node_db_exec(ndb, add_sql) &&
              node_db_exec(ndb, stamp_sql) &&
              node_db_state_set(ndb, "schema_version", &schema_version,
                                sizeof(schema_version)) &&
              node_db_state_set(ndb, "schema_compat_floor", &compat_floor,
                                sizeof(compat_floor));
    if (txn_owned) {
        if (ok)
            ok = node_db_commit(ndb);
        if (!ok)
            (void)node_db_rollback(ndb);
    }
    if (!ok)
        LOG_RETURN(-1, "db", "migrate v%d: additive transaction failed", version);
    *current_ver = version;
    (*applied)++;
    return 0;
}

/* Additive wallet schema steps preserve the compatibility floor. */
static int db_migrate_wallet_additive(struct node_db *ndb, int version, int *current_ver,
                                      int *floor_ver, int *applied)
{
    if (*current_ver >= version) return 0;
    const char *sql = version == 88 ?
        "INSERT OR IGNORE INTO schema_migrations(version) VALUES('088')" :
        "INSERT OR IGNORE INTO schema_migrations(version) VALUES('089')";
    if (!node_db_exec(ndb, sql))
        LOG_RETURN(-1, "db", "migrate v%d: migration stamp failed", version);
    DB_MIGRATE_PERSIST_VERSION_FLOOR(ndb, version, *floor_ver);
    *current_ver = version;
    (*applied)++;
    return 0;
}

static int db_migrate_board_transport(struct node_db *ndb, int *current_ver,
                                      int *floor_ver, int *applied)
{
    if (*current_ver < 94) {
        int columns = 0;
        if (!db_migrate_inspect_scalar(ndb,
                "WITH columns AS (SELECT * FROM pragma_table_xinfo('fleet_board_deliveries','main') "
                "WHERE name COLLATE NOCASE IN ('transport','rtt_plus_one','direct_pushes','tor_pushes')) "
                "SELECT CASE WHEN count(*)=0 THEN 0 WHEN count(*)=4 AND "
                "sum(upper(trim(type))='INTEGER' AND \"notnull\"=1 AND dflt_value='0' AND hidden=0)=4 "
                "THEN 4 ELSE -1 END FROM columns",
                &columns))
            return DB_MIGRATE_SCHEMA_FAILED_PROPAGATE;
        if (columns != 0 && columns != 4) return DB_MIGRATE_SCHEMA_FAILED_PROPAGATE;
        if (db_migrate_additive_sql(ndb, current_ver, floor_ver, applied, 94,
                columns ? "SELECT 1" :
                "ALTER TABLE fleet_board_deliveries ADD COLUMN transport INTEGER NOT NULL DEFAULT 0;"
                "ALTER TABLE fleet_board_deliveries ADD COLUMN rtt_plus_one INTEGER NOT NULL DEFAULT 0;"
                "ALTER TABLE fleet_board_deliveries ADD COLUMN direct_pushes INTEGER NOT NULL DEFAULT 0;"
                "ALTER TABLE fleet_board_deliveries ADD COLUMN tor_pushes INTEGER NOT NULL DEFAULT 0",
                "INSERT OR IGNORE INTO schema_migrations(version) VALUES('094')") < 0)
            return DB_MIGRATE_SCHEMA_FAILED_PROPAGATE;
    }
    return 0;
}

static int db_migrate_owner_pairing(struct node_db *ndb, int *current_ver,
                                    int *floor_ver, int *applied)
{
    if (*current_ver >= 95) return 0;
    int column = 0;
    if (!db_migrate_inspect_scalar(ndb,
            "SELECT coalesce(min(CASE WHEN type='INTEGER' AND "
            "\"notnull\"=1 AND dflt_value='0' AND hidden=0 THEN 1 ELSE -1 END),0) "
            "FROM pragma_table_xinfo('mesh_pairings','main') "
            "WHERE name COLLATE NOCASE='auth_mode'", &column) || column < 0)
        return DB_MIGRATE_SCHEMA_FAILED_PROPAGATE;
    const char *sql = "CREATE TABLE IF NOT EXISTS mesh_pair_invites("
        "invite_hash BLOB PRIMARY KEY NOT NULL CHECK(length(invite_hash)=32),"
        "owner_pubkey BLOB NOT NULL CHECK(length(owner_pubkey)=32),"
        "capability_mask INTEGER NOT NULL CHECK(capability_mask=1),"
        "created_at INTEGER NOT NULL CHECK(created_at>0),"
        "expires_at INTEGER NOT NULL CHECK(expires_at>created_at),"
        "consumed_at INTEGER NOT NULL DEFAULT 0 CHECK(consumed_at>=0))";
    const char *alter = "ALTER TABLE mesh_pairings ADD COLUMN "
        "auth_mode INTEGER NOT NULL DEFAULT 0 CHECK(auth_mode IN (0,1)) "
        "CHECK(auth_mode=0 OR capability_mask=1)";
    char ddl[768];
    int len = snprintf(ddl, sizeof(ddl), "%s;%s", column ? "SELECT 1" : alter, sql);
    if (len < 0 || (size_t)len >= sizeof(ddl))
        return DB_MIGRATE_SCHEMA_FAILED_PROPAGATE;
    return db_migrate_additive_sql(ndb, current_ver, floor_ver, applied, 95,
        ddl, "INSERT OR IGNORE INTO schema_migrations(version) VALUES('095')");
}

static int db_migrate_pcn_pairing(struct node_db *ndb, int *version,
                                  int *floor, int *applied)
{
    if (*version >= 96)
        return 0;
    int pairing_columns = 0, invite_columns = 0;
    if (!db_migrate_inspect_scalar(ndb,
            "SELECT count(*) FROM pragma_table_xinfo('mesh_pairings','main') "
            "WHERE name IN ('peer_endpoint','owner_capabilities')",
            &pairing_columns) ||
        !db_migrate_inspect_scalar(ndb,
            "SELECT count(*) FROM pragma_table_xinfo('mesh_pair_invites','main') "
            "WHERE name='owner_capabilities'", &invite_columns) ||
        pairing_columns == 1)
        return DB_MIGRATE_SCHEMA_FAILED_PROPAGATE;
    const char *pairing = pairing_columns ? "" :
        "ALTER TABLE mesh_pairings ADD COLUMN peer_endpoint TEXT NOT NULL DEFAULT '' "
        "CHECK(length(CAST(peer_endpoint AS BLOB))<71);"
        "ALTER TABLE mesh_pairings ADD COLUMN owner_capabilities INTEGER NOT NULL DEFAULT 0 "
        "CHECK(owner_capabilities IN (0,16));";
    const char *invite = invite_columns ? "" :
        "ALTER TABLE mesh_pair_invites ADD COLUMN owner_capabilities INTEGER NOT NULL DEFAULT 0 "
        "CHECK(owner_capabilities IN (0,16));";
    char ddl[768];
    int len = snprintf(ddl, sizeof(ddl), "%s%s%s", pairing, invite,
        "CREATE INDEX IF NOT EXISTS idx_mesh_pairings_noise "
        "ON mesh_pairings(peer_noise_pubkey,revoked_at,expires_at);"
        "CREATE INDEX IF NOT EXISTS idx_mesh_pairings_endpoint "
        "ON mesh_pairings(pairing_id) WHERE peer_endpoint<>'' AND revoked_at=0");
    if (len < 0 || (size_t)len >= sizeof(ddl))
        return DB_MIGRATE_SCHEMA_FAILED_PROPAGATE;
    return db_migrate_additive_sql(ndb, version, floor, applied, 96, ddl,
        "INSERT OR IGNORE INTO schema_migrations(version) VALUES('096')");
}

static int db_migrate_finish_87(struct node_db *ndb, int *current_ver,
                                int *floor_ver, int *applied,
                                int *version_out, int *floor_out)
{
    if (db_migrate_step_85(ndb, current_ver, floor_ver, applied) < 0)
        return DB_MIGRATE_SCHEMA_FAILED_PROPAGATE;
    if (db_migrate_step_86(ndb, current_ver, floor_ver, applied) < 0)
        return DB_MIGRATE_SCHEMA_FAILED_PROPAGATE;
    if (db_migrate_additive_sql(ndb, current_ver, floor_ver, applied, 87,
            "CREATE INDEX IF NOT EXISTS idx_fleet_board_wiki_latest "
            "ON fleet_board_posts(kind,slug,created_at DESC,id DESC)",
            "INSERT OR IGNORE INTO schema_migrations(version) VALUES('087')") < 0)
        return DB_MIGRATE_SCHEMA_FAILED_PROPAGATE;
    if (db_migrate_wallet_additive(ndb, 88, current_ver, floor_ver, applied) < 0)
        return DB_MIGRATE_SCHEMA_FAILED_PROPAGATE;
    if (db_migrate_wallet_additive(ndb, 89, current_ver, floor_ver, applied) < 0)
        return DB_MIGRATE_SCHEMA_FAILED_PROPAGATE;
    if (db_migrate_additive_sql(ndb, current_ver, floor_ver, applied, 90,
            "CREATE INDEX IF NOT EXISTS idx_fleet_board_app_page "
            "ON fleet_board_posts(room,scope,kind,created_at DESC,id DESC)",
            "INSERT OR IGNORE INTO schema_migrations(version) VALUES('090')") < 0)
        return DB_MIGRATE_SCHEMA_FAILED_PROPAGATE;
    /* v91: bounded per-height digest history of the zslp_ledger and
     * op_return_index catalogs, so a reorg within the window rewinds them
     * exactly instead of dropping them. A derived, rebuildable table that
     * nothing outside those two catalogs reads. */
    if (db_migrate_additive_sql(ndb, current_ver, floor_ver, applied, 91,
            "CREATE TABLE IF NOT EXISTS catalog_digest_history("
            "catalog INTEGER NOT NULL CHECK(catalog IN (1,2)),"
            "height INTEGER NOT NULL CHECK(height>=0),"
            "digest BLOB NOT NULL CHECK(length(digest)=32),"
            "tainted INTEGER NOT NULL DEFAULT 0 CHECK(tainted IN (0,1)),"
            "PRIMARY KEY(catalog,height)) WITHOUT ROWID",
            "INSERT OR IGNORE INTO schema_migrations(version) VALUES('091')") < 0)
        return DB_MIGRATE_SCHEMA_FAILED_PROPAGATE;
    if (db_migrate_additive_sql(ndb, current_ver, floor_ver, applied, 92,
            "CREATE INDEX IF NOT EXISTS idx_blocks_height_state "
            "ON blocks(height,hash,status,file_num,data_pos,undo_pos,num_tx) "
            "WHERE status>=3",
            "INSERT OR IGNORE INTO schema_migrations(version) VALUES('092')") < 0)
        return DB_MIGRATE_SCHEMA_FAILED_PROPAGATE;
    /* v93: what each paired peer answered when this box pushed it a post,
     * one row per (post, peer), bounded by the writer to the newest 4096.
     * Local evidence for the sender; nothing admits or refuses a post by
     * it, and the table can be dropped and rebuilt empty. */
    if (db_migrate_additive_sql(ndb, current_ver, floor_ver, applied, 93,
            "CREATE TABLE IF NOT EXISTS fleet_board_deliveries("
            "post_id BLOB NOT NULL CHECK(length(post_id)=32),"
            "peer BLOB NOT NULL CHECK(length(peer)=32),"
            "verdict INTEGER NOT NULL CHECK(verdict BETWEEN 0 AND 4),"
            "reason TEXT NOT NULL DEFAULT '' CHECK(length(reason)<=40),"
            "at INTEGER NOT NULL CHECK(at>=0),"
            "PRIMARY KEY(post_id,peer)) WITHOUT ROWID;"
            "CREATE INDEX IF NOT EXISTS idx_fleet_board_deliveries_at "
            "ON fleet_board_deliveries(at)",
            "INSERT OR IGNORE INTO schema_migrations(version) VALUES('093')") < 0)
        return DB_MIGRATE_SCHEMA_FAILED_PROPAGATE;
    if (db_migrate_board_transport(ndb, current_ver, floor_ver, applied) < 0)
        return DB_MIGRATE_SCHEMA_FAILED_PROPAGATE;
    if (db_migrate_owner_pairing(ndb, current_ver, floor_ver, applied) < 0)
        return DB_MIGRATE_SCHEMA_FAILED_PROPAGATE;
    if (db_migrate_pcn_pairing(ndb, current_ver, floor_ver, applied) < 0)
        return DB_MIGRATE_SCHEMA_FAILED_PROPAGATE;
    *version_out = *current_ver;
    *floor_out = *floor_ver;
    return *applied;
}

/* v67: signed seller claims bound to a want, direct artifact SHA3,
 * content.v2 CAS root, and optional node-verifiable receipts. This
 * is evidence only: no award, escrow, ZCL movement, or ZC23 issuance.
 * review_state and withdrawn_unix are local-only projection state. */
static int db_migrate_step_67(struct node_db *ndb, int *current_ver,
                              int *floor_ver, int *applied)
{
    if (*current_ver >= 67) return 0;
    if (!node_db_exec(ndb,
            "CREATE TABLE IF NOT EXISTS shop_fulfills("
            "fulfill_id BLOB PRIMARY KEY CHECK(length(fulfill_id)=32),"
            "want_id BLOB NOT NULL CHECK(length(want_id)=32),"
            "wire BLOB NOT NULL CHECK(length(wire)=322),"
            "seller_pubkey BLOB NOT NULL CHECK(length(seller_pubkey)=32),"
            "nonce INTEGER NOT NULL CHECK(nonce>0),"
            "artifact_root BLOB NOT NULL CHECK(length(artifact_root)=32),"
            "content_root BLOB NOT NULL CHECK(length(content_root)=32),"
            "build_receipt_id BLOB NOT NULL "
            "CHECK(length(build_receipt_id)=32),"
            "fuzz_receipt_id BLOB NOT NULL "
            "CHECK(length(fuzz_receipt_id)=32),"
            "bench_receipt_id BLOB NOT NULL "
            "CHECK(length(bench_receipt_id)=32),"
            "issued_unix INTEGER NOT NULL CHECK(issued_unix>0),"
            "expires_unix INTEGER NOT NULL CHECK(expires_unix>issued_unix),"
            "review_state TEXT NOT NULL DEFAULT 'unreviewed' "
            "CHECK(review_state IN "
            "('unreviewed','reviewed_ok','sensitive')),"
            "withdrawn_unix INTEGER NOT NULL DEFAULT 0 "
            "CHECK(withdrawn_unix>=0),"
            "posted_unix INTEGER NOT NULL CHECK(posted_unix>0))")) {
        LOG_ERROR_IN("node_db_migrate_features_v67_up", "db",
                     "migrate v67: shop_fulfills table failed");
        return -1;
    }
    if (!node_db_exec(ndb,
            "CREATE UNIQUE INDEX IF NOT EXISTS "
            "idx_shop_fulfills_seller_nonce "
            "ON shop_fulfills(seller_pubkey,nonce)")) {
        LOG_ERROR_IN("node_db_migrate_features_v67_up", "db",
                     "migrate v67: seller nonce index failed");
        return -1;
    }
    if (!node_db_exec(ndb,
            "CREATE INDEX IF NOT EXISTS idx_shop_fulfills_want "
            "ON shop_fulfills(want_id,posted_unix DESC)")) {
        LOG_ERROR_IN("node_db_migrate_features_v67_up", "db",
                     "migrate v67: want index failed");
        return -1;
    }
    if (!node_db_exec(ndb,
            "CREATE INDEX IF NOT EXISTS idx_shop_fulfills_open "
            "ON shop_fulfills(want_id,expires_unix,withdrawn_unix)")) {
        LOG_ERROR_IN("node_db_migrate_features_v67_up", "db",
                     "migrate v67: open index failed");
        return -1;
    }
    if (!node_db_exec(ndb,
            "INSERT OR IGNORE INTO schema_migrations(version) "
            "VALUES('067')")) {
        LOG_ERROR_IN("node_db_migrate_features_v67_up", "db",
                     "migrate v67: migration stamp failed");
        return -1;
    }
    DB_MIGRATE_PERSIST_VERSION_FLOOR(ndb, 67, *floor_ver);
    *current_ver = 67;
    (*applied)++;
    return 0;
}

/* v68: append-only requester-local async proof events. Existing
 * build_actions remain the exact work identity; signed work_receipts
 * remain evidence authority. This table is a rebuildable, root-bound
 * lifecycle projection and grants neither acceptance nor publication. */
static int db_migrate_step_68(struct node_db *ndb, int *current_ver,
                              int *floor_ver, int *applied)
{
    if (*current_ver >= 68) return 0;
    if (!node_db_exec(ndb,
            "CREATE TABLE IF NOT EXISTS build_proof_events("
            "event_root TEXT NOT NULL UNIQUE CHECK(length(event_root)=64),"
            "prior_event_root TEXT NOT NULL DEFAULT '' "
            "CHECK(length(prior_event_root) IN (0,64)),"
            "action_id TEXT NOT NULL REFERENCES build_actions(action_id) "
            "ON DELETE CASCADE CHECK(length(action_id)=64),"
            "task_root_sha3 TEXT NOT NULL CHECK(length(task_root_sha3)=64),"
            "candidate_root_sha3 TEXT NOT NULL "
            "CHECK(length(candidate_root_sha3)=64),"
            "proof_policy_root_sha3 TEXT NOT NULL "
            "CHECK(length(proof_policy_root_sha3)=64),"
            "context_root_sha3 TEXT NOT NULL DEFAULT '' "
            "CHECK(length(context_root_sha3) IN (0,64)),"
            "receipt_root_sha3 TEXT NOT NULL DEFAULT '' "
            "CHECK(length(receipt_root_sha3) IN (0,64)),"
            "workspace TEXT NOT NULL CHECK(length(workspace) BETWEEN 1 AND 4095),"
            "state TEXT NOT NULL CHECK(state IN ('REQUESTED',"
            "'PEER_DISCOVERED','CONTEXT_READY','RUNNING','REMOTE_GREEN','REMOTE_RED',"
            "'RECEIPT_VERIFIED','REPRODUCED','SUPERSEDED',"
            "'READY_FOR_ACCEPTANCE')),"
            "peer_id INTEGER NOT NULL CHECK(peer_id>=0),"
            "request_id BLOB NOT NULL CHECK(length(request_id)=8),"
            "deadline_at INTEGER NOT NULL CHECK(deadline_at>=0),"
            "elapsed_us INTEGER NOT NULL CHECK(elapsed_us>=0),"
            "created_at INTEGER NOT NULL CHECK(created_at>0))")) {
        LOG_ERROR_IN("node_db_migrate_features_v67_up", "db",
                     "migrate v68: build_proof_events table failed");
        return -1;
    }
    if (!node_db_exec(ndb,
            "CREATE INDEX IF NOT EXISTS idx_build_proof_events_action "
            "ON build_proof_events(action_id,created_at,event_root)")) {
        LOG_ERROR_IN("node_db_migrate_features_v67_up", "db",
                     "migrate v68: action event index failed");
        return -1;
    }
    if (!node_db_exec(ndb,
            "CREATE INDEX IF NOT EXISTS idx_build_proof_events_task "
            "ON build_proof_events(task_root_sha3,created_at)")) {
        LOG_ERROR_IN("node_db_migrate_features_v67_up", "db",
                     "migrate v68: task event index failed");
        return -1;
    }
    if (!node_db_exec(ndb,
            "CREATE UNIQUE INDEX IF NOT EXISTS "
            "idx_build_proof_events_one_successor "
            "ON build_proof_events(prior_event_root) "
            "WHERE prior_event_root<>''")) {
        LOG_ERROR_IN("node_db_migrate_features_v67_up", "db",
                     "migrate v68: event chain index failed");
        return -1;
    }
    if (!node_db_exec(ndb,
            "INSERT OR IGNORE INTO schema_migrations(version) "
            "VALUES('068')")) {
        LOG_ERROR_IN("node_db_migrate_features_v67_up", "db",
                     "migrate v68: migration stamp failed");
        return -1;
    }
    DB_MIGRATE_PERSIST_VERSION_FLOOR(ndb, 68, *floor_ver);
    *current_ver = 68;
    (*applied)++;
    return 0;
}

/* v70: a worker result is quarantined together with the canonical
 * physical execution observation it names. The receipt remains in
 * the existing ledger and the bytes remain in the existing CAS;
 * this column adds no scheduler or cache authority. Empty preserves
 * historical v2 receipts, which cannot satisfy secure admission. */
static int db_migrate_step_70(struct node_db *ndb, int *current_ver,
                              int *floor_ver, int *applied)
{
    if (*current_ver >= 70) return 0;
    if (!node_db_exec(ndb,
            "ALTER TABLE build_receipts ADD COLUMN "
            "observation_sha3 TEXT NOT NULL DEFAULT '' "
            "CHECK(length(observation_sha3) IN (0,64))")) {
        LOG_ERROR_IN("node_db_migrate_features_v67_up", "db",
                     "migrate v70: observation root failed");
        return -1;
    }
    if (!node_db_exec(ndb,
            "CREATE INDEX IF NOT EXISTS "
            "idx_build_receipts_action_observation "
            "ON build_receipts(action_id,observation_sha3,created_at)")) {
        LOG_ERROR_IN("node_db_migrate_features_v67_up", "db",
                     "migrate v70: observation index failed");
        return -1;
    }
    if (!node_db_exec(ndb,
            "INSERT OR IGNORE INTO schema_migrations(version) "
            "VALUES('070')")) {
        LOG_ERROR_IN("node_db_migrate_features_v67_up", "db",
                     "migrate v70: migration stamp failed");
        return -1;
    }
    DB_MIGRATE_PERSIST_VERSION_FLOOR(ndb, 70, *floor_ver);
    *current_ver = 70;
    (*applied)++;
    return 0;
}

/* v71: the last verified encrypted wallet backup survives a process
 * restart as a byte-bound receipt. This is custody readiness evidence,
 * not a substitute for the external backup itself: startup reopens and
 * hashes the named regular file before restoring authority. */
static int db_migrate_step_71(struct node_db *ndb, int *current_ver,
                              int *floor_ver, int *applied)
{
    if (*current_ver >= 71) return 0;
    if (!node_db_exec(ndb,
            "CREATE TABLE IF NOT EXISTS wallet_backup_receipts("
            "singleton_id INTEGER PRIMARY KEY CHECK(singleton_id=1),"
            "completed_unix INTEGER NOT NULL CHECK(completed_unix>0),"
            "key_count INTEGER NOT NULL CHECK(key_count>=0),"
            "tables_verified INTEGER NOT NULL CHECK(tables_verified>0),"
            "size_bytes INTEGER NOT NULL CHECK(size_bytes>0),"
            "file_sha3 BLOB NOT NULL CHECK(length(file_sha3)=32),"
            "backup_path TEXT NOT NULL CHECK(length(backup_path) BETWEEN 1 AND 511))")) {
        LOG_ERROR_IN("node_db_migrate_features_v67_up", "db",
                     "migrate v71: wallet backup receipt table failed");
        return -1;
    }
    if (!node_db_exec(ndb,
            "INSERT OR IGNORE INTO schema_migrations(version) "
            "VALUES('071')")) {
        LOG_ERROR_IN("node_db_migrate_features_v67_up", "db",
                     "migrate v71: migration stamp failed");
        return -1;
    }
    DB_MIGRATE_PERSIST_VERSION_FLOOR(ndb, 71, *floor_ver);
    *current_ver = 71;
    (*applied)++;
    return 0;
}

/* v72: unused transparent change keys are durable state. Private key
 * rows alone cannot distinguish an unused keypool entry from an
 * already-issued receive/change key after restart. */
static int db_migrate_step_72(struct node_db *ndb, int *current_ver,
                              int *floor_ver, int *applied)
{
    if (*current_ver >= 72) return 0;
    if (!node_db_exec(ndb,
            "CREATE TABLE IF NOT EXISTS wallet_keypool("
            "pubkey_hash BLOB PRIMARY KEY CHECK(length(pubkey_hash)=20),"
            "generation INTEGER NOT NULL UNIQUE CHECK(generation>=0),"
            "FOREIGN KEY(pubkey_hash) REFERENCES wallet_keys(pubkey_hash) "
            "ON DELETE CASCADE)")) {
        LOG_ERROR_IN("node_db_migrate_features_v67_up", "db",
                     "migrate v72: wallet keypool table failed");
        return -1;
    }
    if (!node_db_exec(ndb,
            "INSERT OR IGNORE INTO schema_migrations(version) "
            "VALUES('072')")) {
        LOG_ERROR_IN("node_db_migrate_features_v67_up", "db",
                     "migrate v72: migration stamp failed");
        return -1;
    }
    DB_MIGRATE_PERSIST_VERSION_FLOOR(ndb, 72, *floor_ver);
    *current_ver = 72;
    (*applied)++;
    return 0;
}

/* v73: bind a bounded agent grant to the canonical durable intent and
 * remember its exact once-only debit across crashes/retries. The full
 * bearer id never leaves node.db after the local CLI presents it. */
static int db_migrate_step_73(struct node_db *ndb, int *current_ver,
                              int *floor_ver, int *applied)
{
    if (*current_ver >= 73) return 0;
    if (!node_db_exec(ndb,
            "ALTER TABLE vault_intents ADD COLUMN agent_session_id "
            "TEXT NOT NULL DEFAULT '' CHECK(length(agent_session_id) "
            "IN (0,32))")) {
        LOG_ERROR_IN("node_db_migrate_features_v67_up", "db",
                     "migrate v73: intent agent binding failed");
        return -1;
    }
    if (!node_db_exec(ndb,
            "ALTER TABLE vault_intents ADD COLUMN agent_debited_zat "
            "INTEGER NOT NULL DEFAULT 0 CHECK(agent_debited_zat>=0)")) {
        LOG_ERROR_IN("node_db_migrate_features_v67_up", "db",
                     "migrate v73: intent debit marker failed");
        return -1;
    }
    if (!node_db_exec(ndb,
            "INSERT OR IGNORE INTO schema_migrations(version) "
            "VALUES('073')")) {
        LOG_ERROR_IN("node_db_migrate_features_v67_up", "db",
                     "migrate v73: migration stamp failed");
        return -1;
    }
    DB_MIGRATE_PERSIST_VERSION_FLOOR(ndb, 73, *floor_ver);
    *current_ver = 73;
    (*applied)++;
    return 0;
}

/* v74: an owner-minted dev grant may narrow the generic custody
 * policy to an explicit wallet floor. Existing grants retain the
 * historical 0.25-ZCL floor; only a newly confirmed grant can name a
 * different floor, and every grant remains wallet-identity bound. */
static int db_migrate_step_74(struct node_db *ndb, int *current_ver,
                              int *floor_ver, int *applied)
{
    if (*current_ver >= 74) return 0;
    if (!node_db_exec(ndb,
            "ALTER TABLE agent_sessions ADD COLUMN reserve_floor_zat "
            "INTEGER NOT NULL DEFAULT 25000000 "
            "CHECK(reserve_floor_zat>=0 AND "
            "reserve_floor_zat<=2100000000000000)")) {
        LOG_ERROR_IN("node_db_migrate_features_v67_up", "db",
                     "migrate v74: session reserve floor failed");
        return -1;
    }
    if (!node_db_exec(ndb,
            "INSERT OR IGNORE INTO schema_migrations(version) "
            "VALUES('074')")) {
        LOG_ERROR_IN("node_db_migrate_features_v67_up", "db",
                     "migrate v74: migration stamp failed");
        return -1;
    }
    DB_MIGRATE_PERSIST_VERSION_FLOOR(ndb, 74, *floor_ver);
    *current_ver = 74;
    (*applied)++;
    return 0;
}

/* v76: private local machine-pairing authority. The record binds one
 * network, active ZID master, persistent Noise static key, narrow
 * capability mask, expiry, and sticky revocation generation. It holds
 * public identity only and is never published to the DHT or Commons. */
static int db_migrate_step_76(struct node_db *ndb, int *current_ver,
                              int *floor_ver, int *applied)
{
    if (*current_ver >= 76) return 0;
    if (!node_db_exec(ndb,
            "CREATE TABLE IF NOT EXISTS mesh_pairings("
            "pairing_id TEXT PRIMARY KEY CHECK(length(pairing_id)=64),"
            "network_genesis BLOB NOT NULL CHECK(length(network_genesis)=32),"
            "peer_master_pubkey BLOB NOT NULL "
            "CHECK(length(peer_master_pubkey)=32),"
            "peer_noise_pubkey BLOB NOT NULL "
            "CHECK(length(peer_noise_pubkey)=32),"
            "capability_mask INTEGER NOT NULL CHECK(capability_mask>0),"
            "delegation_sequence INTEGER NOT NULL "
            "CHECK(delegation_sequence>0),"
            "paired_at INTEGER NOT NULL CHECK(paired_at>0),"
            "expires_at INTEGER NOT NULL CHECK(expires_at>paired_at),"
            "revoked_at INTEGER NOT NULL DEFAULT 0 CHECK(revoked_at>=0),"
            "revocation_generation INTEGER NOT NULL DEFAULT 0 "
            "CHECK(revocation_generation>=0),"
            "UNIQUE(network_genesis,peer_master_pubkey,peer_noise_pubkey))")) {
        LOG_ERROR_IN("node_db_migrate_features_v67_up", "db",
                     "migrate v76: mesh_pairings table failed");
        return -1;
    }
    if (!node_db_exec(ndb,
            "CREATE INDEX IF NOT EXISTS idx_mesh_pairings_active "
            "ON mesh_pairings(revoked_at,expires_at)")) {
        LOG_ERROR_IN("node_db_migrate_features_v67_up", "db",
                     "migrate v76: mesh_pairings index failed");
        return -1;
    }
    if (!node_db_exec(ndb,
            "INSERT OR IGNORE INTO schema_migrations(version) "
            "VALUES('076')")) {
        LOG_ERROR_IN("node_db_migrate_features_v67_up", "db",
                     "migrate v76: migration stamp failed");
        return -1;
    }
    DB_MIGRATE_PERSIST_VERSION_FLOOR(ndb, 76, *floor_ver);
    *current_ver = 76;
    (*applied)++;
    return 0;
}

/* v77: latest exact signed status evidence for each private local
 * pairing. This is an observational projection, never authority. */
static int db_migrate_step_77(struct node_db *ndb, int *current_ver,
                              int *floor_ver, int *applied)
{
    if (*current_ver >= 77) return 0;
    if (!node_db_exec(ndb,
            "CREATE TABLE IF NOT EXISTS mesh_machine_observations("
            "pairing_id TEXT PRIMARY KEY REFERENCES mesh_pairings(pairing_id) "
            "ON DELETE CASCADE CHECK(length(pairing_id)=64),"
            "receipt_wire BLOB NOT NULL "
            "CHECK(length(receipt_wire) BETWEEN 400 AND 4496),"
            "receipt_root BLOB NOT NULL CHECK(length(receipt_root)=32),"
            "status INTEGER NOT NULL CHECK(status BETWEEN 0 AND 9),"
            "observed_unix INTEGER NOT NULL CHECK(observed_unix>0),"
            "expires_unix INTEGER NOT NULL CHECK(expires_unix>observed_unix),"
            "received_unix INTEGER NOT NULL CHECK(received_unix>0))")) {
        LOG_ERROR_IN("node_db_migrate_features_v67_up", "db",
                     "migrate v77: mesh machine observations failed");
        return -1;
    }
    if (!node_db_exec(ndb,
            "INSERT OR IGNORE INTO schema_migrations(version) "
            "VALUES('077')")) {
        LOG_ERROR_IN("node_db_migrate_features_v67_up", "db",
                     "migrate v77: migration stamp failed");
        return -1;
    }
    DB_MIGRATE_PERSIST_VERSION_FLOOR(ndb, 77, *floor_ver);
    *current_ver = 77;
    (*applied)++;
    return 0;
}

/* v78: exact, insert-only private-object receive grants. Pairing is
 * the subject authority; one-use consumption and sticky revocation
 * remain durable across retries and process restarts. */
static int db_migrate_step_78(struct node_db *ndb, int *current_ver,
                              int *floor_ver, int *applied)
{
    if (*current_ver >= 78) return 0;
    if (!node_db_exec(ndb,
            "CREATE TABLE IF NOT EXISTS mesh_capability_grants("
            "grant_id TEXT PRIMARY KEY CHECK(length(grant_id)=64),"
            "pairing_id TEXT NOT NULL REFERENCES mesh_pairings(pairing_id) "
            "ON DELETE CASCADE CHECK(length(pairing_id)=64),"
            "operation INTEGER NOT NULL CHECK(operation=1),"
            "plaintext_root BLOB NOT NULL CHECK(length(plaintext_root)=32),"
            "ciphertext_root BLOB NOT NULL CHECK(length(ciphertext_root)=32),"
            "object_size_bytes INTEGER NOT NULL CHECK(object_size_bytes BETWEEN 1 AND 1073741824),"
            "ciphertext_size_bytes INTEGER NOT NULL CHECK(ciphertext_size_bytes>=object_size_bytes AND ciphertext_size_bytes<=2147483648),"
            "storage_limit_bytes INTEGER NOT NULL CHECK(storage_limit_bytes>=ciphertext_size_bytes AND storage_limit_bytes<=2147483648),"
            "transfer_limit_bytes INTEGER NOT NULL CHECK(transfer_limit_bytes>=ciphertext_size_bytes AND transfer_limit_bytes<=2147483648),"
            "chunk_limit INTEGER NOT NULL CHECK(chunk_limit BETWEEN 1 AND 4096),"
            "max_chunk_bytes INTEGER NOT NULL CHECK(max_chunk_bytes BETWEEN 1 AND 4194304),"
            "wall_limit_seconds INTEGER NOT NULL CHECK(wall_limit_seconds BETWEEN 1 AND 86400),"
            "nonce BLOB NOT NULL CHECK(length(nonce)=32),"
            "deny_mask INTEGER NOT NULL CHECK(deny_mask=63),"
            "issued_at INTEGER NOT NULL CHECK(issued_at>0),"
            "not_before INTEGER NOT NULL CHECK(not_before>=issued_at),"
            "expires_at INTEGER NOT NULL CHECK(expires_at>not_before AND expires_at-issued_at<=2592000),"
            "consumed_at INTEGER NOT NULL DEFAULT 0 CHECK(consumed_at=0 OR (consumed_at>=not_before AND consumed_at<expires_at)),"
            "revoked_at INTEGER NOT NULL DEFAULT 0 CHECK(revoked_at=0 OR revoked_at>=issued_at),"
            "revocation_generation INTEGER NOT NULL DEFAULT 0 CHECK((revoked_at=0 AND revocation_generation=0) OR (revoked_at>0 AND revocation_generation>0)),"
            "CHECK(chunk_limit*max_chunk_bytes>=ciphertext_size_bytes))")) {
        LOG_ERROR_IN("node_db_migrate_features_v67_up", "db",
                     "migrate v78: mesh capability grants failed");
        return -1;
    }
    if (!node_db_exec(ndb,
            "CREATE INDEX IF NOT EXISTS "
            "idx_mesh_capability_grants_pairing_state ON "
            "mesh_capability_grants(pairing_id,revoked_at,consumed_at,expires_at)")) {
        LOG_ERROR_IN("node_db_migrate_features_v67_up", "db",
                     "migrate v78: mesh capability grant index failed");
        return -1;
    }
    if (!node_db_exec(ndb,
            "INSERT OR IGNORE INTO schema_migrations(version) "
            "VALUES('078')")) {
        LOG_ERROR_IN("node_db_migrate_features_v67_up", "db",
                     "migrate v78: migration stamp failed");
        return -1;
    }
    DB_MIGRATE_PERSIST_VERSION_FLOOR(ndb, 78, *floor_ver);
    *current_ver = 78;
    (*applied)++;
    return 0;
}

/* v80: the fleet AI message board and wiki — one append-only, signed,
 * gossiped ledger every full node carries. `seq` is this node's local
 * arrival order and `chain_hash` chains the ids in that order, so the
 * local ledger is tamper-evident; neither is gossiped and neither
 * orders the board for anybody else. Posts are application overlay
 * and are never consulted by consensus. Every column the wire signs
 * is bounded here too, so a row that could not have been a valid post
 * cannot be inserted even by a local bug. */
static int db_migrate_step_80(struct node_db *ndb, int *current_ver,
                              int *floor_ver, int *applied)
{
    if (*current_ver >= 80) return 0;
    if (!node_db_exec(ndb,
            "CREATE TABLE IF NOT EXISTS fleet_board_posts("
            "id BLOB PRIMARY KEY CHECK(length(id)=32),"
            "seq INTEGER NOT NULL,"
            "kind INTEGER NOT NULL CHECK(kind BETWEEN 1 AND 7),"
            "created_at INTEGER NOT NULL CHECK(created_at>0),"
            "ttl INTEGER NOT NULL CHECK(ttl BETWEEN 1 AND 2592000),"
            "expires_at INTEGER NOT NULL CHECK(expires_at>created_at),"
            "ref BLOB NOT NULL CHECK(length(ref)=32),"
            "host_pubkey BLOB NOT NULL CHECK(length(host_pubkey)=32),"
            "agent TEXT NOT NULL CHECK(length(agent)<=64),"
            "slug TEXT NOT NULL CHECK(length(slug)<=64),"
            "title TEXT NOT NULL CHECK(length(title)<=128),"
            "supersedes BLOB NOT NULL CHECK(length(supersedes)=32),"
            "receipt TEXT NOT NULL CHECK(length(receipt)<=256),"
            "text TEXT NOT NULL CHECK(length(text) BETWEEN 1 AND 16384),"
            "body_bytes INTEGER NOT NULL CHECK(body_bytes BETWEEN 1 AND 17408),"
            "signature BLOB NOT NULL CHECK(length(signature)=64),"
            "chain_prev BLOB NOT NULL CHECK(length(chain_prev)=32),"
            "chain_hash BLOB NOT NULL CHECK(length(chain_hash)=32),"
            "received_at INTEGER NOT NULL CHECK(received_at>=0))")) {
        LOG_ERROR_IN("node_db_migrate_features_v67_up", "db",
                     "migrate v80: fleet board table failed");
        return -1;
    }
    if (!node_db_exec(ndb,
            "CREATE UNIQUE INDEX IF NOT EXISTS idx_fleet_board_seq "
            "ON fleet_board_posts(seq)")) {
        LOG_ERROR_IN("node_db_migrate_features_v67_up", "db",
                     "migrate v80: fleet board seq index failed");
        return -1;
    }
    /* The three reads the board actually makes: newest-first listing,
     * "has anything answered this post" for --open, and the wiki's
     * latest-revision-per-slug resolution. */
    if (!node_db_exec(ndb,
            "CREATE INDEX IF NOT EXISTS idx_fleet_board_created "
            "ON fleet_board_posts(created_at DESC,id)")) {
        LOG_ERROR_IN("node_db_migrate_features_v67_up", "db",
                     "migrate v80: fleet board created index failed");
        return -1;
    }
    if (!node_db_exec(ndb,
            "CREATE INDEX IF NOT EXISTS idx_fleet_board_ref "
            "ON fleet_board_posts(ref,kind)")) {
        LOG_ERROR_IN("node_db_migrate_features_v67_up", "db",
                     "migrate v80: fleet board ref index failed");
        return -1;
    }
    if (!node_db_exec(ndb,
            "CREATE INDEX IF NOT EXISTS idx_fleet_board_slug "
            "ON fleet_board_posts(slug,created_at DESC,id)")) {
        LOG_ERROR_IN("node_db_migrate_features_v67_up", "db",
                     "migrate v80: fleet board slug index failed");
        return -1;
    }
    if (!node_db_exec(ndb,
            "INSERT OR IGNORE INTO schema_migrations(version) "
            "VALUES('080')")) {
        LOG_ERROR_IN("node_db_migrate_features_v67_up", "db",
                     "migrate v80: migration stamp failed");
        return -1;
    }
    DB_MIGRATE_PERSIST_VERSION_FLOOR(ndb, 80, *floor_ver);
    *current_ver = 80;
    (*applied)++;
    return 0;
}

static int db_migrate_steps_80_84(struct node_db *ndb, int *version, int *floor, int *applied)
{
    if (db_migrate_step_80(ndb, version, floor, applied) < 0) return -1;
    (void)db_migrate_step_81(ndb, version, floor, applied);
    if (db_migrate_step_82(ndb, version, applied, *floor) < 0)
        return DB_MIGRATE_SCHEMA_FAILED_PROPAGATE;
    if (db_migrate_owned_step(ndb, version, *floor, applied, 83, store_purchases_v83_apply) < 0)
        return DB_MIGRATE_SCHEMA_FAILED_PROPAGATE;
    if (db_migrate_owned_step(ndb, version, *floor, applied, 84, db_migrate_v84_apply) < 0)
        return DB_MIGRATE_SCHEMA_FAILED_PROPAGATE;
    return 0;
}

int node_db_migrate_features_v67_up(struct node_db *ndb, int *version,
                                    int *floor)
{
    int applied = 0;
    int current_ver = *version;
    int floor_ver = *floor;
    if (db_migrate_step_67(ndb, &current_ver, &floor_ver, &applied) < 0)
        return -1;
    if (db_migrate_step_68(ndb, &current_ver, &floor_ver, &applied) < 0)
        return -1;
    {
        int r = db_migrate_step_69(ndb, &current_ver, &floor_ver, &applied);
        if (r < 0) {
            *version = current_ver;
            *floor = floor_ver;
            return r;
        }
    }
    if (db_migrate_step_70(ndb, &current_ver, &floor_ver, &applied) < 0)
        return -1;
    if (db_migrate_step_71(ndb, &current_ver, &floor_ver, &applied) < 0)
        return -1;
    if (db_migrate_step_72(ndb, &current_ver, &floor_ver, &applied) < 0)
        return -1;
    if (db_migrate_step_73(ndb, &current_ver, &floor_ver, &applied) < 0)
        return -1;
    if (db_migrate_step_74(ndb, &current_ver, &floor_ver, &applied) < 0)
        return -1;
    {
        int r = db_migrate_step_75(ndb, &current_ver, &floor_ver, &applied);
        if (r < 0) {
            *version = current_ver;
            *floor = floor_ver;
            return r;
        }
    }
    if (db_migrate_step_76(ndb, &current_ver, &floor_ver, &applied) < 0)
        return -1;
    if (db_migrate_step_77(ndb, &current_ver, &floor_ver, &applied) < 0)
        return -1;
    if (db_migrate_step_78(ndb, &current_ver, &floor_ver, &applied) < 0)
        return -1;
    {
        int r = db_migrate_step_79(ndb, &current_ver, &floor_ver, &applied);
        if (r < 0) {
            *version = current_ver;
            *floor = floor_ver;
            return r;
        }
    }
    int steps_80_84 = db_migrate_steps_80_84(ndb, &current_ver, &floor_ver, &applied);
    if (steps_80_84 < 0) return steps_80_84;
    return db_migrate_finish_87(ndb, &current_ver, &floor_ver, &applied,
                                version, floor);
}
