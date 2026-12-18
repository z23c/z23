/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Distributed under the MIT software license, see the accompanying
 * file COPYING or http://www.opensource.org/licenses/mit-license.php.
 *
 * ar-validate-skip:schema-ddl-not-a-row
 *   Baseline schema DDL array (SCHEMA[]) plus create_schema(), split out
 *   of database.c to keep that file under the framework file-size ceiling.
 *   The DDL is not a row record, so the validates_* / AR_BEGIN_SAVE
 *   lifecycle does not apply. */

#include "base/hex.h"
#include "base/serialize_le.h"
#include "models/database.h"
#include "models/database_internal.h"
#include "platform/time_compat.h"
#include "session/fleet_board_proto.h"
#include "util/log_macros.h"
#include "util/ar_step_readonly.h"

#include <errno.h>
#include <fcntl.h>
#include <string.h>
#include <unistd.h>

#include <sqlite3.h>
#include <stdio.h>

static const char *SCHEMA[] = {
    /* Blockchain */
    "CREATE TABLE IF NOT EXISTS blocks ("
    "hash BLOB PRIMARY KEY,height INTEGER NOT NULL,"
    "prev_hash BLOB NOT NULL,version INTEGER NOT NULL,"
    "merkle_root BLOB NOT NULL,time INTEGER NOT NULL,"
    "bits INTEGER NOT NULL,nonce BLOB NOT NULL,"
    "solution BLOB NOT NULL,chain_work BLOB NOT NULL,"
    "status INTEGER NOT NULL DEFAULT 0,"
    "file_num INTEGER,data_pos INTEGER,undo_pos INTEGER,"
    "num_tx INTEGER NOT NULL DEFAULT 0,"
    "sapling_root BLOB,sprout_root BLOB,"
    "sapling_value INTEGER DEFAULT 0,"
    "sprout_value INTEGER DEFAULT 0)",

    "CREATE UNIQUE INDEX IF NOT EXISTS idx_blocks_height"
    " ON blocks(height) WHERE status >= 3",

    "CREATE INDEX IF NOT EXISTS idx_blocks_prev"
    " ON blocks(prev_hash)",

    "CREATE INDEX IF NOT EXISTS idx_blocks_chainwork"
    " ON blocks(chain_work DESC)",

    "CREATE INDEX IF NOT EXISTS idx_blocks_height_state"
    " ON blocks(height,hash,status,file_num,data_pos,undo_pos,num_tx)"
    " WHERE status>=3",

    /* Private local mesh authority. Public identities are stored only after
     * explicit operator confirmation. Migration 100 adds relay credentials
     * after earlier table rebuilds. */
    "CREATE TABLE IF NOT EXISTS mesh_pairings("
    "pairing_id TEXT PRIMARY KEY CHECK(length(pairing_id)=64),"
    "network_genesis BLOB NOT NULL CHECK(length(network_genesis)=32),"
    "peer_master_pubkey BLOB NOT NULL CHECK(length(peer_master_pubkey)=32),"
    "peer_noise_pubkey BLOB NOT NULL CHECK(length(peer_noise_pubkey)=32),"
    "capability_mask INTEGER NOT NULL CHECK(capability_mask>0),"
    "delegation_sequence INTEGER NOT NULL CHECK(delegation_sequence>0),"
    "paired_at INTEGER NOT NULL CHECK(paired_at>0),"
    "expires_at INTEGER NOT NULL CHECK(expires_at>paired_at),"
    "revoked_at INTEGER NOT NULL DEFAULT 0 CHECK(revoked_at>=0),"
    "revocation_generation INTEGER NOT NULL DEFAULT 0 "
    "CHECK(revocation_generation>=0),"
    "auth_mode INTEGER NOT NULL DEFAULT 0 CHECK(auth_mode IN (0,1)) "
    "CHECK(auth_mode=0 OR capability_mask IN (1,17,33,49,65,81,97,113)),"
    "UNIQUE(network_genesis,peer_master_pubkey,peer_noise_pubkey))",

    "CREATE INDEX IF NOT EXISTS idx_mesh_pairings_active"
    " ON mesh_pairings(revoked_at,expires_at)",

    "CREATE TABLE IF NOT EXISTS mesh_pair_invites("
    "invite_hash BLOB PRIMARY KEY NOT NULL CHECK(length(invite_hash)=32),"
    "owner_pubkey BLOB NOT NULL CHECK(length(owner_pubkey)=32),"
    "capability_mask INTEGER NOT NULL CHECK(capability_mask IN (1,17,33,49,65,81,97,113)),"
    "created_at INTEGER NOT NULL CHECK(created_at>0),"
    "expires_at INTEGER NOT NULL CHECK(expires_at>created_at),"
    "consumed_at INTEGER NOT NULL DEFAULT 0 CHECK(consumed_at>=0))",

    /* Private-object grants bind both machines and move monotonically from
     * available to claimed to completed. Sealed chunks are canonical 64 KiB
     * records with 65,520 plaintext bytes and a 16-byte authentication tag. */
    "CREATE TABLE IF NOT EXISTS mesh_capability_grants("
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
    "CHECK((claimed_at=0 AND length(transfer_id)=0 AND consumed_at=0) OR "
    "(claimed_at>=not_before AND claimed_at<expires_at AND length(transfer_id)=32 "
    "AND (consumed_at=0 OR (consumed_at>=claimed_at AND consumed_at<expires_at)))))",

    "CREATE INDEX IF NOT EXISTS idx_mesh_capability_grants_pairing_state"
    " ON mesh_capability_grants(pairing_id,revoked_at,consumed_at,expires_at)",

    /* Latest exact signed status evidence. This rebuildable projection never
     * grants pairing or capability authority; stale evidence remains stored
     * so readers can distinguish it from a machine never observed. */
    "CREATE TABLE IF NOT EXISTS mesh_machine_observations("
    "pairing_id TEXT PRIMARY KEY REFERENCES mesh_pairings(pairing_id) "
    "ON DELETE CASCADE CHECK(length(pairing_id)=64),"
    "receipt_wire BLOB NOT NULL CHECK(length(receipt_wire) BETWEEN 400 AND 4496),"
    "receipt_root BLOB NOT NULL CHECK(length(receipt_root)=32),"
    "status INTEGER NOT NULL CHECK(status BETWEEN 0 AND 9),"
    "observed_unix INTEGER NOT NULL CHECK(observed_unix>0),"
    "expires_unix INTEGER NOT NULL CHECK(expires_unix>observed_unix),"
    "received_unix INTEGER NOT NULL CHECK(received_unix>0))",

    /* Transaction index */
    "CREATE TABLE IF NOT EXISTS transactions ("
    "txid BLOB PRIMARY KEY,block_hash BLOB NOT NULL,"
    "block_height INTEGER NOT NULL,tx_index INTEGER NOT NULL,"
    "file_num INTEGER NOT NULL,file_pos INTEGER NOT NULL,"
    "is_coinbase INTEGER NOT NULL DEFAULT 0)",

    "CREATE INDEX IF NOT EXISTS idx_tx_block"
    " ON transactions(block_hash)",

    "CREATE INDEX IF NOT EXISTS idx_tx_height"
    " ON transactions(block_height)",

    /* UTXO set — PROJECTION (rebuildable cache) of progress.kv `coins`
     * (coins_kv, the canonical store co-committed with the stage cursor).
     * Read by explorer/RPC/wallet and the fast-sync SERVE path (until
     * canonical-plan step 5). NEVER consulted by consensus/recovery
     * decisions — authority is coins_kv + reducer_frontier_derive_coins_best
     * (wave 2). */
    "CREATE TABLE IF NOT EXISTS utxos ("
    "txid BLOB NOT NULL,vout INTEGER NOT NULL,"
    "value INTEGER NOT NULL CHECK(value >= 0 AND value <= 2100000000000000),"
    "script BLOB NOT NULL,"
    "script_type INTEGER NOT NULL DEFAULT 0,"
    "address_hash BLOB,height INTEGER NOT NULL CHECK(height >= 0),"
    "is_coinbase INTEGER NOT NULL DEFAULT 0,"
    "PRIMARY KEY (txid,vout))",

    "CREATE INDEX IF NOT EXISTS idx_utxo_address"
    " ON utxos(address_hash) WHERE address_hash IS NOT NULL",

    "CREATE INDEX IF NOT EXISTS idx_utxo_value"
    " ON utxos(value DESC)",

    "CREATE INDEX IF NOT EXISTS idx_utxo_height"
    " ON utxos(height)",

    /* Every index node_db_drop_indexes() drops is in this schema, so the open
     * after a rebuild that a shutdown stopped recreates each of them. */
    "CREATE INDEX IF NOT EXISTS idx_utxo_height_value"
    " ON utxos(height, value)",

    /* Snapshot receive staging.
     * P2P snapshot sync must never write directly to active utxos before
     * FlyClient and SHA3 verification pass. This table is cleared at boot
     * and on every receive begin/failure, then atomically promoted. */
    "CREATE TABLE IF NOT EXISTS snapshot_staging_utxos ("
    "txid BLOB NOT NULL,vout INTEGER NOT NULL,"
    "value INTEGER NOT NULL CHECK(value >= 0 AND value <= 2100000000000000),"
    "script BLOB NOT NULL,"
    "script_type INTEGER NOT NULL DEFAULT 0,"
    "address_hash BLOB,height INTEGER NOT NULL CHECK(height >= 0),"
    "is_coinbase INTEGER NOT NULL DEFAULT 0,"
    "PRIMARY KEY (txid,vout))",

    "CREATE INDEX IF NOT EXISTS idx_snapshot_staging_height"
    " ON snapshot_staging_utxos(height)",

    /* Sapling nullifiers & anchors */
    "CREATE TABLE IF NOT EXISTS sapling_nullifiers ("
    "nullifier BLOB PRIMARY KEY)",

    "CREATE TABLE IF NOT EXISTS sapling_anchors ("
    "anchor BLOB PRIMARY KEY,height INTEGER NOT NULL)",

    "CREATE INDEX IF NOT EXISTS idx_sapling_anchor_height"
    " ON sapling_anchors(height)",

    /* Wallet keys */
    "CREATE TABLE IF NOT EXISTS wallet_keys ("
    "pubkey_hash BLOB PRIMARY KEY,pubkey BLOB NOT NULL,"
    "privkey BLOB NOT NULL,compressed INTEGER NOT NULL DEFAULT 1,"
    "created_at INTEGER NOT NULL DEFAULT 0)",

    "CREATE TABLE IF NOT EXISTS wallet_keypool ("
    "pubkey_hash BLOB PRIMARY KEY CHECK(length(pubkey_hash)=20),"
    "generation INTEGER NOT NULL UNIQUE CHECK(generation>=0),"
    "FOREIGN KEY(pubkey_hash) REFERENCES wallet_keys(pubkey_hash) "
    "ON DELETE CASCADE)",

    "CREATE TABLE IF NOT EXISTS wallet_key_encryption ("
    "id INTEGER PRIMARY KEY CHECK (id=1),"
    "wrapped_dek BLOB NOT NULL)",

    "CREATE TABLE IF NOT EXISTS wallet_sapling_keys ("
    "ivk BLOB PRIMARY KEY,xsk BLOB NOT NULL,xfvk BLOB NOT NULL,"
    "diversifier BLOB NOT NULL,pk_d BLOB NOT NULL,"
    "child_index INTEGER NOT NULL,"
    "address TEXT NOT NULL DEFAULT '')",

    "CREATE INDEX IF NOT EXISTS idx_sapling_key_addr"
    " ON wallet_sapling_keys(address)",

    "CREATE TABLE IF NOT EXISTS wallet_sapling_diversifier ("
    "ivk BLOB PRIMARY KEY CHECK(length(ivk)=32),"
    "next_index INTEGER NOT NULL CHECK(next_index>=0))",

    "CREATE TABLE IF NOT EXISTS wallet_scripts ("
    "script_hash BLOB PRIMARY KEY,redeem_script BLOB NOT NULL)",

    "CREATE TABLE IF NOT EXISTS wallet_seed ("
    "id INTEGER PRIMARY KEY CHECK (id=1),"
    "seed BLOB NOT NULL,next_child INTEGER NOT NULL DEFAULT 0)",

    /* Watch-only addresses (importaddress) MUST be in the baseline
     * schema — if missing, wallet_sqlite_open() silently fails preparing
     * its watch_only statements and every restart regenerates the
     * keypool against empty memory. See WALLET_PERSISTENCE_PLAN §2. */
    "CREATE TABLE IF NOT EXISTS wallet_watch_only ("
    "address_hash BLOB PRIMARY KEY,address TEXT NOT NULL,"
    "created_at INTEGER NOT NULL)",

    /* Wallet transactions & notes */
    "CREATE TABLE IF NOT EXISTS wallet_transactions ("
    "txid BLOB PRIMARY KEY,raw_tx BLOB NOT NULL,"
    "block_hash BLOB,block_height INTEGER,"
    "time_received INTEGER NOT NULL,"
    "from_me INTEGER NOT NULL DEFAULT 0,fee INTEGER)",

    "CREATE INDEX IF NOT EXISTS idx_wtx_height"
    " ON wallet_transactions(block_height)",

    "CREATE INDEX IF NOT EXISTS idx_wtx_time"
    " ON wallet_transactions(time_received DESC)",

    "CREATE TABLE IF NOT EXISTS wallet_utxos ("
    "txid BLOB NOT NULL,vout INTEGER NOT NULL,"
    "value INTEGER NOT NULL CHECK(value >= 0 AND value <= 2100000000000000),"
    "address_hash BLOB NOT NULL,"
    "script BLOB NOT NULL,height INTEGER NOT NULL CHECK(height >= 0),"
    "spent_txid BLOB,spent_vin INTEGER,"
    "is_coinbase INTEGER NOT NULL DEFAULT 0,"
    "PRIMARY KEY (txid,vout))",

    "CREATE INDEX IF NOT EXISTS idx_wutxo_unspent"
    " ON wallet_utxos(address_hash) WHERE spent_txid IS NULL",

    "CREATE INDEX IF NOT EXISTS idx_wutxo_spent"
    " ON wallet_utxos(spent_txid) WHERE spent_txid IS NOT NULL",

    "CREATE TABLE IF NOT EXISTS wallet_sapling_notes ("
    "txid BLOB NOT NULL,output_index INTEGER NOT NULL,"
    "value INTEGER NOT NULL,rcm BLOB NOT NULL,memo BLOB,"
    "ivk BLOB NOT NULL,diversifier BLOB NOT NULL,"
    "pk_d BLOB NOT NULL,cm BLOB NOT NULL,"
    "nullifier BLOB NOT NULL UNIQUE,"
    "block_height INTEGER,spent_txid BLOB,"
    "address TEXT,"
    "source TEXT NOT NULL DEFAULT 'local',"
    "PRIMARY KEY (txid,output_index))",

    "CREATE INDEX IF NOT EXISTS idx_snote_unspent"
    " ON wallet_sapling_notes(ivk) WHERE spent_txid IS NULL",

    "CREATE INDEX IF NOT EXISTS idx_snote_nullifier"
    " ON wallet_sapling_notes(nullifier)",

    "CREATE INDEX IF NOT EXISTS idx_snote_address"
    " ON wallet_sapling_notes(address) WHERE spent_txid IS NULL",

    "CREATE TABLE IF NOT EXISTS wallet_ironwood_keys ("
    "ivk BLOB PRIMARY KEY,"
    "sk BLOB NOT NULL,"
    "ak BLOB NOT NULL,"
    "nk BLOB NOT NULL,"
    "rivk BLOB NOT NULL,"
    "dk BLOB NOT NULL,"
    "ovk BLOB NOT NULL,"
    "child_index INTEGER NOT NULL DEFAULT 0,"
    "next_diversifier INTEGER NOT NULL DEFAULT 0,"
    "address TEXT NOT NULL DEFAULT '')",

    "CREATE TABLE IF NOT EXISTS wallet_ironwood_notes ("
    "txid BLOB NOT NULL,action_index INTEGER NOT NULL,"
    "value INTEGER NOT NULL,rho BLOB NOT NULL,"
    "rseed BLOB NOT NULL,memo BLOB,"
    "ivk BLOB NOT NULL,diversifier BLOB NOT NULL,"
    "pk_d BLOB NOT NULL,cmx BLOB NOT NULL,"
    "nullifier BLOB NOT NULL UNIQUE,"
    "block_height INTEGER,spent_txid BLOB,"
    "address TEXT,"
    "witness_data BLOB,"
    "witness_height INTEGER DEFAULT 0,"
    "PRIMARY KEY (txid,action_index))",

    "CREATE INDEX IF NOT EXISTS idx_inote_unspent"
    " ON wallet_ironwood_notes(ivk) WHERE spent_txid IS NULL",

    "CREATE INDEX IF NOT EXISTS idx_inote_nullifier"
    " ON wallet_ironwood_notes(nullifier)",

    "CREATE INDEX IF NOT EXISTS idx_inote_address"
    " ON wallet_ironwood_notes(address) WHERE spent_txid IS NULL",

    /* Wallet persistence canary (boot-time self-test; see
     * contexts/wallet/modules/wallet/include/wallet/wallet_canary.h). */
    "CREATE TABLE IF NOT EXISTS wallet_canary ("
    "id INTEGER PRIMARY KEY CHECK (id=1),"
    "probe BLOB NOT NULL,"
    "ts INTEGER NOT NULL)",

    /* Mempool */
    "CREATE TABLE IF NOT EXISTS mempool ("
    "txid BLOB PRIMARY KEY,raw_tx BLOB NOT NULL,"
    "fee INTEGER NOT NULL,size INTEGER NOT NULL,"
    "time_added INTEGER NOT NULL,height_added INTEGER NOT NULL,"
    "spends_coinbase INTEGER NOT NULL DEFAULT 0)",

    "CREATE INDEX IF NOT EXISTS idx_mempool_fee"
    " ON mempool(fee DESC)",

    "CREATE TABLE IF NOT EXISTS mempool_spends ("
    "txid BLOB NOT NULL,spent_txid BLOB NOT NULL,"
    "spent_vout INTEGER NOT NULL,"
    "PRIMARY KEY (spent_txid,spent_vout))",

    /* Peers */
    "CREATE TABLE IF NOT EXISTS peers ("
    "id INTEGER PRIMARY KEY AUTOINCREMENT,"
    "ip BLOB NOT NULL,port INTEGER NOT NULL,"
    "services INTEGER NOT NULL DEFAULT 0,"
    "last_seen INTEGER NOT NULL,last_try INTEGER DEFAULT 0,"
    "attempts INTEGER DEFAULT 0,source BLOB,"
    "bandwidth_score INTEGER NOT NULL DEFAULT 0,"
    "is_zcl23 INTEGER NOT NULL DEFAULT 0,"
    "UNIQUE(ip,port))",

    "CREATE INDEX IF NOT EXISTS idx_peers_seen"
    " ON peers(last_seen DESC)",

    "CREATE INDEX IF NOT EXISTS idx_peers_zcl23_score"
    " ON peers(is_zcl23 DESC, bandwidth_score DESC)",

    /* File services */
    "CREATE TABLE IF NOT EXISTS file_services ("
    "ip BLOB NOT NULL,port INTEGER NOT NULL,"
    "p2p_port INTEGER,last_seen INTEGER,"
    "is_zcl23 INTEGER DEFAULT 1,"
    "UNIQUE(ip,port))",

    /* Explorer projection tables — the full per-block indexer (node.db
     * only). Mirrors the migration DDL (database_migrate.c v7 op_returns +
     * v9 tx_outputs/inputs/sapling/joinsplits/sprout/view_integrity) so a
     * FRESH db has them at prepare_statements() time (the explorer-index
     * cached statements are prepared before migrations run). The migration
     * blocks stay for upgrading pre-v9 databases; CREATE TABLE IF NOT EXISTS
     * is idempotent so there is no conflict. */
    "CREATE TABLE IF NOT EXISTS op_returns ("
    "txid BLOB PRIMARY KEY,"
    "block_height INTEGER NOT NULL,"
    "script BLOB NOT NULL,"
    "is_slp INTEGER NOT NULL DEFAULT 0)",
    "CREATE INDEX IF NOT EXISTS idx_opret_height ON op_returns(block_height)",
    "CREATE INDEX IF NOT EXISTS idx_opret_slp"
    " ON op_returns(is_slp) WHERE is_slp = 1",

    "CREATE TABLE IF NOT EXISTS tx_outputs ("
    "txid BLOB NOT NULL, vout INTEGER NOT NULL,"
    "value INTEGER NOT NULL, script_type INTEGER NOT NULL DEFAULT 0,"
    "address_hash BLOB, block_height INTEGER NOT NULL,"
    "PRIMARY KEY (txid, vout))",
    "CREATE INDEX IF NOT EXISTS idx_txo_addr"
    " ON tx_outputs(address_hash) WHERE address_hash IS NOT NULL",
    "CREATE INDEX IF NOT EXISTS idx_txo_height ON tx_outputs(block_height)",
    "CREATE INDEX IF NOT EXISTS idx_txo_hodl_scan"
    " ON tx_outputs(block_height, value, txid, vout)",

    "CREATE TABLE IF NOT EXISTS tx_inputs ("
    "txid BLOB NOT NULL, vin_index INTEGER NOT NULL,"
    "prev_txid BLOB NOT NULL, prev_vout INTEGER NOT NULL,"
    "block_height INTEGER NOT NULL,"
    "PRIMARY KEY (txid, vin_index))",
    "CREATE INDEX IF NOT EXISTS idx_txi_prev ON tx_inputs(prev_txid, prev_vout)",
    "CREATE INDEX IF NOT EXISTS idx_txi_prev_height"
    " ON tx_inputs(prev_txid, prev_vout, block_height)",
    "CREATE INDEX IF NOT EXISTS idx_txi_height ON tx_inputs(block_height)",

    "CREATE TABLE IF NOT EXISTS sapling_spends ("
    "txid BLOB NOT NULL, spend_index INTEGER NOT NULL,"
    "cv BLOB NOT NULL, anchor BLOB NOT NULL,"
    "nullifier BLOB NOT NULL, rk BLOB NOT NULL,"
    "block_height INTEGER NOT NULL,"
    "PRIMARY KEY (txid, spend_index))",
    "CREATE INDEX IF NOT EXISTS idx_ss_nf ON sapling_spends(nullifier)",
    "CREATE INDEX IF NOT EXISTS idx_ss_height ON sapling_spends(block_height)",

    "CREATE TABLE IF NOT EXISTS sapling_outputs ("
    "txid BLOB NOT NULL, output_index INTEGER NOT NULL,"
    "cv BLOB NOT NULL, cm BLOB NOT NULL,"
    "ephemeral_key BLOB NOT NULL, block_height INTEGER NOT NULL,"
    "PRIMARY KEY (txid, output_index))",
    "CREATE INDEX IF NOT EXISTS idx_so_height ON sapling_outputs(block_height)",

    "CREATE TABLE IF NOT EXISTS joinsplits ("
    "txid BLOB NOT NULL, js_index INTEGER NOT NULL,"
    "vpub_old INTEGER NOT NULL, vpub_new INTEGER NOT NULL,"
    "anchor BLOB NOT NULL, block_height INTEGER NOT NULL,"
    "PRIMARY KEY (txid, js_index))",
    "CREATE INDEX IF NOT EXISTS idx_js_height ON joinsplits(block_height)",

    "CREATE TABLE IF NOT EXISTS sprout_nullifiers ("
    "nullifier BLOB PRIMARY KEY,"
    "txid BLOB NOT NULL, block_height INTEGER NOT NULL)",
    "CREATE INDEX IF NOT EXISTS idx_spnf_height"
    " ON sprout_nullifiers(block_height)",

    "CREATE TABLE IF NOT EXISTS view_integrity ("
    "height INTEGER PRIMARY KEY,"
    "sha3_hash BLOB NOT NULL)",

    /* Once-only record of keyed wallet sends (models/wallet_send_once.h).
     * Created idempotently on every open, so it needs no version step. */
    "CREATE TABLE IF NOT EXISTS wallet_send_once ("
    "key_hash BLOB PRIMARY KEY CHECK(length(key_hash)=32),"
    "digest BLOB NOT NULL CHECK(length(digest)=32),"
    "state INTEGER NOT NULL CHECK(state BETWEEN 1 AND 3),"
    "txid BLOB CHECK(txid IS NULL OR length(txid)=32),"
    "created_at INTEGER NOT NULL CHECK(created_at>0),"
    "updated_at INTEGER NOT NULL CHECK(updated_at>=created_at))",
    "CREATE INDEX IF NOT EXISTS idx_wallet_send_once_created"
    " ON wallet_send_once(created_at)",

    /* Owner-consented local hosting state. Pending signed bytes are durable
     * before publication; this table is not a board or network authority. */
    "CREATE TABLE IF NOT EXISTS app_host_intents ("
    "local_host BLOB NOT NULL CHECK(length(local_host)=32),"
    "carrier_root TEXT NOT NULL CHECK(length(carrier_root)=64),"
    "name TEXT NOT NULL, publisher TEXT NOT NULL, release_root TEXT NOT NULL,"
    "sha256 TEXT NOT NULL, size INTEGER NOT NULL CHECK(size>0 AND size<=5242880),"
    "recurring INTEGER NOT NULL CHECK(recurring=1),"
    "enabled INTEGER NOT NULL CHECK(enabled IN(0,1)),"
    "generation INTEGER NOT NULL CHECK(generation>0), due_at INTEGER NOT NULL CHECK(due_at>=0),"
    "renewal_slot INTEGER NOT NULL CHECK(renewal_slot>=0),"
    "retry_count INTEGER NOT NULL CHECK(retry_count BETWEEN 0 AND 31),"
    "replacement_count INTEGER NOT NULL CHECK(replacement_count BETWEEN 0 AND 1),"
    "slot_endpoint TEXT NOT NULL, slot_post_id BLOB NOT NULL CHECK(length(slot_post_id)=32),"
    "pending INTEGER NOT NULL CHECK(pending IN(0,1)), pending_wire BLOB NOT NULL,"
    "pending_id BLOB NOT NULL CHECK(length(pending_id)=32),"
    "pending_created_at INTEGER NOT NULL CHECK(pending_created_at>=0),"
    "pending_generation INTEGER NOT NULL CHECK(pending_generation>=0),"
    "PRIMARY KEY(local_host,carrier_root))",
    "CREATE INDEX IF NOT EXISTS idx_app_host_intents_due "
    "ON app_host_intents(enabled,due_at,local_host,carrier_root)",

    /* Node state */
    "CREATE TABLE IF NOT EXISTS node_state ("
    "key TEXT PRIMARY KEY,value BLOB)",

    "INSERT OR IGNORE INTO node_state(key,value)"
    " VALUES('schema_version',X'01000000')",

    NULL
};

bool create_schema(struct node_db *ndb)
{
    /* Every statement in SCHEMA[] is either CREATE TABLE IF NOT EXISTS,
     * CREATE INDEX IF NOT EXISTS, or INSERT OR IGNORE — all idempotent.
     * ALTER TABLE statements belong in versioned migration blocks in
     * node_db_migrate(), not here.  Any failure at this layer is a real
     * schema regression and must halt boot. */
    for (int i = 0; SCHEMA[i] != NULL; i++) {
        char buf[48];
        snprintf(buf, sizeof(buf), "schema[%d]", i);
        int64_t started = platform_time_monotonic_ms();
        int rc = db_exec_checked(ndb->db, SCHEMA[i], buf);
        int64_t elapsed = platform_time_monotonic_ms() - started;
        /* Zero-based ordinal maps directly to SCHEMA[] without logging SQL.
         * Keep fast idempotent boot statements quiet. */
        if (elapsed >= 1000)
            LOG_INFO("db", "schema[%d] slow statement elapsed_ms=%lld rc=%d",
                     i, (long long)elapsed, rc);
        if (rc != SQLITE_OK)
            return false;
    }
    return true;
}

/* Matches the post rebuild in v82, including the inline-bundle kind range,
 * then v84/v87/v90 indexes and v93/v94 delivery storage. */
#define MESH_POST_SCHEMA \
    "CREATE TABLE fleet_board_posts(" \
    "id BLOB PRIMARY KEY CHECK(length(id)=32)," \
    "seq INTEGER NOT NULL," \
    "kind INTEGER NOT NULL CHECK(kind BETWEEN 1 AND 64)," \
    "created_at INTEGER NOT NULL CHECK(created_at>0)," \
    "ttl INTEGER NOT NULL CHECK(ttl BETWEEN 1 AND 2592000)," \
    "expires_at INTEGER NOT NULL CHECK(expires_at>created_at)," \
    "ref BLOB NOT NULL CHECK(length(ref)=32)," \
    "host_pubkey BLOB NOT NULL CHECK(length(host_pubkey)=32)," \
    "agent TEXT NOT NULL CHECK(length(agent)<=64)," \
    "slug TEXT NOT NULL CHECK(length(slug)<=64)," \
    "title TEXT NOT NULL CHECK(length(title)<=128)," \
    "supersedes BLOB NOT NULL CHECK(length(supersedes)=32)," \
    "receipt TEXT NOT NULL CHECK(length(receipt)<=256)," \
    "text TEXT NOT NULL CHECK(length(text) BETWEEN 1 AND 16384)," \
    "body_bytes INTEGER NOT NULL CHECK(body_bytes BETWEEN 1 AND 17408)," \
    "signature BLOB NOT NULL CHECK(length(signature)=64)," \
    "chain_prev BLOB NOT NULL CHECK(length(chain_prev)=32)," \
    "chain_hash BLOB NOT NULL CHECK(length(chain_hash)=32)," \
    "received_at INTEGER NOT NULL CHECK(received_at>=0)," \
    "scope INTEGER NOT NULL DEFAULT 0 CHECK(scope BETWEEN 0 AND 2)," \
    "room TEXT NOT NULL DEFAULT '' CHECK(length(room)<=32)," \
    "arrival INTEGER NOT NULL DEFAULT 0 CHECK(arrival>=0)"
static_assert(FLEET_BOARD_PQ_SIG_BYTES == 7856, "board PQ schema size");
#define MESH_POST_PQ_COLUMN \
    "pq_signature BLOB CHECK(pq_signature IS NULL OR " \
    "(typeof(pq_signature)='blob' AND length(pq_signature)=7856))"
#define MESH_POST_STORED_BYTES_COLUMN \
    "stored_bytes INTEGER GENERATED ALWAYS AS " \
    "(body_bytes + coalesce(length(pq_signature),0)) VIRTUAL"
#define MESH_POST_QUOTA_INDEX \
    "CREATE INDEX idx_fleet_board_quota " \
    "ON fleet_board_posts(host_pubkey,scope,kind,received_at,ttl)"
#define MESH_POST_RECLAIM_INDEX \
    "CREATE INDEX idx_fleet_board_reclaim " \
    "ON fleet_board_posts(expires_at,received_at)"
static const char *const MESH_SCHEMA[] = {
    "CREATE TABLE mesh_db_meta("
    "key TEXT PRIMARY KEY,value BLOB NOT NULL) WITHOUT ROWID",
    MESH_POST_SCHEMA ", " MESH_POST_PQ_COLUMN ", " MESH_POST_STORED_BYTES_COLUMN ")",
    "CREATE UNIQUE INDEX idx_fleet_board_seq ON fleet_board_posts(seq)",
    "CREATE UNIQUE INDEX idx_fleet_board_arrival ON fleet_board_posts(arrival)",
    "CREATE INDEX idx_fleet_board_created ON fleet_board_posts(created_at DESC,id)",
    "CREATE INDEX idx_fleet_board_ref ON fleet_board_posts(ref,kind)",
    "CREATE INDEX idx_fleet_board_slug ON fleet_board_posts(slug,created_at DESC,id)",
    "CREATE INDEX idx_fleet_board_room ON fleet_board_posts(room,created_at DESC,id)",
    "CREATE INDEX idx_fleet_board_wiki_latest "
    "ON fleet_board_posts(kind,slug,created_at DESC,id DESC)",
    "CREATE INDEX idx_fleet_board_app_page "
    "ON fleet_board_posts(room,scope,kind,created_at DESC,id DESC)",
    MESH_POST_QUOTA_INDEX,
    MESH_POST_RECLAIM_INDEX,
    "CREATE TABLE fleet_board_deliveries("
    "post_id BLOB NOT NULL CHECK(length(post_id)=32),"
    "peer BLOB NOT NULL CHECK(length(peer)=32),"
    "verdict INTEGER NOT NULL CHECK(verdict BETWEEN 0 AND 4),"
    "reason TEXT NOT NULL DEFAULT '' CHECK(length(reason)<=40),"
    "at INTEGER NOT NULL CHECK(at>=0),"
    "transport INTEGER NOT NULL DEFAULT 0,"
    "rtt_plus_one INTEGER NOT NULL DEFAULT 0,"
    "direct_pushes INTEGER NOT NULL DEFAULT 0,"
    "tor_pushes INTEGER NOT NULL DEFAULT 0,"
    "PRIMARY KEY(post_id,peer)) WITHOUT ROWID",
    "CREATE INDEX idx_fleet_board_deliveries_at ON fleet_board_deliveries(at)",
    "CREATE TABLE fleet_board_threads("
    "root_id BLOB PRIMARY KEY CHECK(length(root_id)=32),"
    "scope INTEGER NOT NULL DEFAULT 0 CHECK(scope BETWEEN 0 AND 2),"
    "room TEXT NOT NULL DEFAULT '' CHECK(length(room)<=32),"
    "reply_count INTEGER NOT NULL DEFAULT 0 CHECK(reply_count>=0),"
    "last_reply_at INTEGER NOT NULL DEFAULT 0 CHECK(last_reply_at>=0),"
    "updated_at INTEGER NOT NULL DEFAULT 0 CHECK(updated_at>=0)) WITHOUT ROWID",
    "CREATE INDEX idx_fleet_board_threads_updated "
    "ON fleet_board_threads(scope,room,last_reply_at DESC,root_id)",
};

static int mesh_query_int(sqlite3 *db, const char *sql)
{
    sqlite3_stmt *stmt = NULL;
    int result = -1;
    if (sqlite3_prepare_v2(db, sql, -1, &stmt, NULL) == SQLITE_OK &&
        ar_step_checked(stmt, "mesh database query", NULL) == ZCL_STEP_ROW)
        result = sqlite3_column_int(stmt, 0);
    sqlite3_finalize(stmt);
    return result;
}

static bool mesh_schema_has_row(sqlite3 *db, const char *query, const char *val)
{
    sqlite3_stmt *stmt = NULL;
    bool ok = sqlite3_prepare_v2(db, query, -1, &stmt, NULL) == SQLITE_OK &&
        sqlite3_bind_text(stmt, 1, val, -1, SQLITE_STATIC) == SQLITE_OK &&
        ar_step_checked(stmt, "mesh database query", NULL) == ZCL_STEP_ROW;
    sqlite3_finalize(stmt);
    return ok;
}

static bool mesh_schema_has_ddl(sqlite3 *db, const char *ddl)
{
    return mesh_schema_has_row(
        db, "SELECT 1 FROM main.sqlite_schema WHERE sql=?1", ddl);
}

static bool mesh_schema_apply(struct node_db *mdb, bool fresh)
{
    for (size_t i = 0; i < sizeof(MESH_SCHEMA) / sizeof(*MESH_SCHEMA); i++) {
        bool ok = fresh ? node_db_exec(mdb, MESH_SCHEMA[i])
                        : mesh_schema_has_ddl(mdb->db, MESH_SCHEMA[i]);
        if (!ok)
            LOG_FAIL("db", "mesh database: refused schema object: %s", MESH_SCHEMA[i]);
    }
    return true;
}

static bool mesh_schema_upgrade_index(struct node_db *mdb, const char *name,
                                      const char *ddl)
{
    if (mesh_schema_has_row(
            mdb->db, "SELECT 1 FROM main.sqlite_schema WHERE name=?1", name))
        return true;
    return node_db_exec(mdb, ddl);
}

static bool mesh_schema_upgrade_board(struct node_db *mdb)
{
    if (mesh_schema_has_ddl(mdb->db, MESH_POST_SCHEMA ")") &&
        (!node_db_exec(mdb, "ALTER TABLE fleet_board_posts ADD COLUMN "
                            MESH_POST_PQ_COLUMN) ||
         !node_db_exec(mdb, "ALTER TABLE fleet_board_posts ADD COLUMN "
                            MESH_POST_STORED_BYTES_COLUMN)))
        return false;
    return mesh_schema_upgrade_index(mdb, "idx_fleet_board_quota",
                                     MESH_POST_QUOTA_INDEX) &&
           mesh_schema_upgrade_index(mdb, "idx_fleet_board_reclaim",
                                     MESH_POST_RECLAIM_INDEX);
}

bool create_mesh_schema(struct node_db *mdb)
{
    if (!node_db_exec(mdb, "BEGIN IMMEDIATE"))
        return false; // raw-return-ok:node_db_exec logs the SQLite failure
    int count = mesh_query_int(mdb->db,
        "SELECT count(*) FROM main.sqlite_schema WHERE sql IS NOT NULL");
    bool ok = count >= 0;
    if (ok && count > 0) {
        ok = mesh_schema_upgrade_board(mdb);
        if (ok)
            count = mesh_query_int(mdb->db,
                "SELECT count(*) FROM main.sqlite_schema WHERE sql IS NOT NULL");
    }
    ok = ok &&
         (count == 0 || count == (int)(sizeof(MESH_SCHEMA) / sizeof(*MESH_SCHEMA))) &&
         mesh_schema_apply(mdb, count == 0) && node_db_exec(mdb, "COMMIT");
    if (!ok) {
        (void)node_db_exec(mdb, "ROLLBACK");
        LOG_FAIL("db", "mesh database: incompatible or unreadable schema");
    }
    return true;
}

static int mesh_legacy_columns(sqlite3 *db, const char *table)
{
    char sql[256];
    snprintf(sql, sizeof(sql),
        "SELECT CASE WHEN EXISTS(SELECT 1 FROM nodesrc.sqlite_schema WHERE "
        "name='%s' AND type<>'table') THEN -1 ELSE "
        "(SELECT count(*) FROM pragma_table_info('%s','nodesrc')) "
        "END", table, table);
    return mesh_query_int(db, sql);
}

static bool mesh_copy_posts(struct node_db *mdb)
{
#define MESH_POST_BASE "id,seq,kind,created_at,ttl,expires_at,ref,host_pubkey," \
    "agent,slug,title,supersedes,receipt,text,body_bytes,signature," \
    "chain_prev,chain_hash,received_at"
    const char *tail;
    switch (mesh_legacy_columns(mdb->db, "fleet_board_posts")) {
    case 0: return true;
    case 19: tail = "0,'',seq"; break;
    case 21: tail = "scope,room,seq"; break;
    case 22: tail = "scope,room,arrival"; break;
    default: LOG_FAIL("db", "mesh backfill: unsupported legacy posts schema");
    }
    char sql[768];
    snprintf(sql, sizeof(sql),
        "INSERT INTO main.fleet_board_posts(" MESH_POST_BASE ",scope,room,arrival) "
        "SELECT " MESH_POST_BASE ",%s FROM nodesrc.fleet_board_posts ORDER BY seq", tail);
#undef MESH_POST_BASE
    return node_db_exec(mdb, sql);
}

static bool mesh_copy_deliveries(struct node_db *mdb)
{
#define MESH_DELIVERY_BASE "post_id,peer,verdict,reason,at"
#define MESH_DELIVERY_EXTRA "transport,rtt_plus_one,direct_pushes,tor_pushes"
    switch (mesh_legacy_columns(mdb->db, "fleet_board_deliveries")) {
    case 0: return true;
    case 5: return node_db_exec(mdb,
        "INSERT INTO main.fleet_board_deliveries(" MESH_DELIVERY_BASE ") "
        "SELECT " MESH_DELIVERY_BASE " FROM nodesrc.fleet_board_deliveries");
    case 9: return node_db_exec(mdb,
        "INSERT INTO main.fleet_board_deliveries(" MESH_DELIVERY_BASE "," MESH_DELIVERY_EXTRA ") "
        "SELECT " MESH_DELIVERY_BASE "," MESH_DELIVERY_EXTRA " FROM nodesrc.fleet_board_deliveries");
    default: LOG_FAIL("db", "mesh backfill: unsupported legacy deliveries schema");
    }
#undef MESH_DELIVERY_BASE
#undef MESH_DELIVERY_EXTRA
}

static bool mesh_copy_threads(struct node_db *mdb)
{
#define MESH_THREAD_COLUMNS "root_id,scope,room,reply_count,last_reply_at,updated_at"
    switch (mesh_legacy_columns(mdb->db, "fleet_board_threads")) {
    case 0: return true;
    case 6: return node_db_exec(mdb,
        "INSERT INTO main.fleet_board_threads(" MESH_THREAD_COLUMNS ") "
        "SELECT " MESH_THREAD_COLUMNS " FROM nodesrc.fleet_board_threads");
    default: LOG_FAIL("db", "mesh backfill: unsupported legacy threads schema");
    }
#undef MESH_THREAD_COLUMNS
}

static void mesh_source_uri(const char *path, char *uri)
{
    memcpy(uri, "file:", 5);
    uri += 5;
#ifdef _WIN32
    if (path[0] && path[1] == ':') {
        memcpy(uri, "///", 3);
        uri += 3;
    }
#endif
    /* Caller reserves three bytes for every source byte. Escape percent as
     * well so SQLite cannot decode path bytes as part of an injected URI. */
    while (*path) {
        unsigned char c = (unsigned char)*path++;
#ifdef _WIN32
        if (c == '\\')
            c = '/';
#endif
        if (c == '?' || c == '#' || c == '%') {
            *uri++ = '%';
            zcl_hex_encode(&c, 1, uri);
            uri += 2;
            continue;
        }
        *uri++ = (char)c;
    }
    memcpy(uri, "?mode=ro", sizeof("?mode=ro"));
}

static bool mesh_attach_source(sqlite3 *db, const char *uri)
{
    sqlite3_stmt *stmt = NULL;
    bool ok = sqlite3_prepare_v2(db, "ATTACH DATABASE ?1 AS nodesrc", -1,
                                &stmt, NULL) == SQLITE_OK &&
              sqlite3_bind_text(stmt, 1, uri, -1, SQLITE_STATIC) == SQLITE_OK &&
              ar_step_checked(stmt, "mesh backfill attach", NULL) == ZCL_STEP_DONE;
    sqlite3_finalize(stmt);
    if (!ok)
        LOG_WARN("db", "mesh backfill: read-only node.db attach failed: %s",
                 sqlite3_errmsg(db));
    return ok;
}

static bool mesh_copy_and_stamp(struct node_db *mdb, bool attached)
{
    if (!node_db_exec(mdb, "BEGIN IMMEDIATE"))
        return false; // raw-return-ok:node_db_exec logs the SQLite failure
    /* A legacy chain cannot safely be merged with independently written rows.
     * Plain INSERT also makes every constraint failure roll back the batch. */
    bool empty = mesh_query_int(mdb->db,
        "SELECT NOT (EXISTS(SELECT 1 FROM main.fleet_board_posts) OR "
        "EXISTS(SELECT 1 FROM main.fleet_board_deliveries) OR "
        "EXISTS(SELECT 1 FROM main.fleet_board_threads))") == 1;
    if (!empty)
        LOG_WARN("db", "mesh backfill: unstamped destination is not empty or unreadable");
    bool ok = empty &&
        (!attached || (mesh_copy_posts(mdb) && mesh_copy_deliveries(mdb) &&
                       mesh_copy_threads(mdb))) &&
        node_db_exec(mdb, "INSERT INTO main.mesh_db_meta(key,value) "
                          "VALUES('node_db_backfill_v1',X'01')") &&
        node_db_exec(mdb, "COMMIT");
    if (!ok)
        (void)node_db_exec(mdb, "ROLLBACK");
    return ok;
}

bool mesh_db_backfill_from_node_db(struct node_db *mdb, const char *datadir)
{
    int stamped = mesh_query_int(mdb->db,
        "SELECT COALESCE((SELECT CASE WHEN value=X'01' THEN 1 ELSE -1 END "
        "FROM main.mesh_db_meta WHERE key='node_db_backfill_v1'),0)");
    if (stamped != 0)
        return stamped == 1;
    char path[sizeof(mdb->path)];
    int len = snprintf(path, sizeof(path), "%s/node.db", datadir);
    if (len < 0 || (size_t)len >= sizeof(path))
        LOG_FAIL("db", "mesh backfill: node.db path is too long");
    struct node_db_file_stat st;
    if (node_db_stat_path(path, &st) != 0) {
        if (errno == ENOENT)
            return mesh_copy_and_stamp(mdb, false);
        LOG_FAIL("db", "mesh backfill: cannot stat node.db: %s", strerror(errno));
    }
    if (!st.is_regular || st.size <= 0)
        LOG_FAIL("db", "mesh backfill: expected a nonempty regular node.db");
    char uri[3 * sizeof(path) + 24];
    mesh_source_uri(path, uri);
    if (!mesh_attach_source(mdb->db, uri))
        return false; // raw-return-ok:mesh_attach_source logs the refusal
    bool copied = mesh_copy_and_stamp(mdb, true);
    return node_db_exec(mdb, "DETACH DATABASE nodesrc") && copied;
}

static bool aux_db_configure(struct node_db *db, bool memory,
                             const char *label, const char *pragmas)
{
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_busy_timeout(db->db, ZCL_NODE_DB_BUSY_TIMEOUT_MS) != SQLITE_OK)
        LOG_FAIL("db", "%s database: cannot set busy timeout", label);
    bool row = sqlite3_prepare_v2(db->db, "PRAGMA journal_mode=WAL",
                                  -1, &stmt, NULL) == SQLITE_OK &&
               ar_step_checked(stmt, "aux database journal mode", NULL) == ZCL_STEP_ROW;
    const char *mode = row ? (const char *)sqlite3_column_text(stmt, 0) : NULL;
    bool configured = mode && strcmp(mode, memory ? "memory" : "wal") == 0;
    sqlite3_finalize(stmt);
    if (!configured)
        LOG_FAIL("db", "%s database: cannot establish journal mode", label);
    return node_db_exec(db, pragmas);
}

bool mesh_db_configure(struct node_db *mdb, bool memory)
{
    return aux_db_configure(mdb, memory, "mesh",
        "PRAGMA synchronous=NORMAL;PRAGMA cache_size=-4096;PRAGMA mmap_size=0;"
        "PRAGMA wal_autocheckpoint=1000;PRAGMA journal_size_limit=16777216;"
        "PRAGMA temp_store=MEMORY;PRAGMA foreign_keys=ON");
}

void mesh_db_close(struct node_db *mdb)
{
    if (mdb && mdb->open) {
        int rc = sqlite3_wal_checkpoint_v2(mdb->db, NULL, SQLITE_CHECKPOINT_TRUNCATE,
                                          NULL, NULL);
        if (rc != SQLITE_OK)
            LOG_WARN("db", "mesh database: truncate checkpoint failed (%d)", rc);
    }
    node_db_close(mdb);
}

/* ── Independent telemetry.db schema, identity, and legacy node.db drop ── */

/* Exact v27 DDL from database_migrate_features.c:430-445 (IF NOT EXISTS
 * stripped, matching main.sqlite_schema.sql). */
#define TELEMETRY_OBS_TABLE_DDL \
    "CREATE TABLE peer_chain_observations (" \
    "id INTEGER PRIMARY KEY AUTOINCREMENT," \
    "peer_id INTEGER NOT NULL," \
    "addr TEXT NOT NULL DEFAULT ''," \
    "user_agent TEXT NOT NULL DEFAULT ''," \
    "version INTEGER NOT NULL DEFAULT 0," \
    "best_height INTEGER NOT NULL DEFAULT -1," \
    "tip_hash TEXT NOT NULL DEFAULT ''," \
    "latency_us INTEGER NOT NULL DEFAULT 0," \
    "inbound INTEGER NOT NULL DEFAULT 0," \
    "first_seen INTEGER NOT NULL DEFAULT 0," \
    "last_seen INTEGER NOT NULL DEFAULT 0," \
    "observed_at INTEGER NOT NULL)"

#define TELEMETRY_OBS_INDEX_DDL \
    "CREATE INDEX idx_peer_chain_obs_observed_at " \
    "ON peer_chain_observations(observed_at DESC)"

static const char *const TELEMETRY_SCHEMA[] = {
    TELEMETRY_OBS_TABLE_DDL,
    TELEMETRY_OBS_INDEX_DDL,
};

static bool telemetry_header_has_app_id(const char *path)
{
    if (!path || strcmp(path, ":memory:") == 0)
        return false;
    unsigned char hdr[100];
    size_t got = 0;
#ifndef _WIN32
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0)
        return false;
    while (got < sizeof(hdr)) {
        ssize_t n = read(fd, hdr + got, sizeof(hdr) - got);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) break;
        got += (size_t)n;
    }
    (void)close(fd);
#else
    FILE *f = fopen(path, "rb");
    if (!f)
        return false;
    got = fread(hdr, 1, sizeof(hdr), f);
    (void)fclose(f);
#endif
    if (got < sizeof(hdr))
        return false;
    static const char magic[16] = "SQLite format 3";
    if (memcmp(hdr, magic, 16) != 0)
        return false;
    uint32_t app_id = zcl_read_u32_be(hdr + 68);
    return app_id == (uint32_t)TELEMETRY_DB_APPLICATION_ID;
}

static int telemetry_read_pragma_i64(sqlite3 *db, const char *sql, int64_t *out)
{
    sqlite3_stmt *stmt = NULL;
    int rc = sqlite3_prepare_v2(db, sql, -1, &stmt, NULL);
    if (rc != SQLITE_OK)
        return rc;
    struct zcl_result step_err = {0};
    enum zcl_step st = ar_step_checked(stmt, "telemetry pragma read", &step_err);
    if (st == ZCL_STEP_ROW) {
        *out = sqlite3_column_int64(stmt, 0);
        rc = SQLITE_OK;
    } else if (st == ZCL_STEP_DONE) {
        rc = SQLITE_ERROR;
    } else {
        rc = step_err.code ? step_err.code : SQLITE_ERROR;
    }
    int fin = sqlite3_finalize(stmt);
    if (rc == SQLITE_OK && fin != SQLITE_OK)
        rc = fin;
    return rc;
}

static bool telemetry_rc_is_corrupt(int rc)
{
    int primary = rc & 0xff;
    return primary == SQLITE_CORRUPT || primary == SQLITE_NOTADB;
}

enum telemetry_id_check telemetry_db_check_identity(sqlite3 *db,
                                                    const char *path)
{
    if (!db)
        return TELEMETRY_ID_ERROR;
    if (sqlite3_busy_timeout(db, ZCL_NODE_DB_BUSY_TIMEOUT_MS) != SQLITE_OK)
        return TELEMETRY_ID_ERROR;
    if (db_exec_checked(db, "PRAGMA mmap_size=0;PRAGMA temp_store=MEMORY",
                        "telemetry_id_pragmas") != SQLITE_OK)
        return TELEMETRY_ID_ERROR;

    int64_t app_id = 0;
    int rc = telemetry_read_pragma_i64(db, "PRAGMA main.application_id", &app_id);
    if (rc != SQLITE_OK) {
        if (telemetry_rc_is_corrupt(rc))
            return telemetry_header_has_app_id(path)
                ? TELEMETRY_ID_CORRUPT : TELEMETRY_ID_WRONG;
        return TELEMETRY_ID_ERROR;
    }
    if ((uint32_t)app_id != (uint32_t)TELEMETRY_DB_APPLICATION_ID)
        return TELEMETRY_ID_WRONG;

    int64_t user_ver = 0;
    rc = telemetry_read_pragma_i64(db, "PRAGMA main.user_version", &user_ver);
    if (rc != SQLITE_OK) {
        if (telemetry_rc_is_corrupt(rc))
            return TELEMETRY_ID_CORRUPT;
        return TELEMETRY_ID_ERROR;
    }
    if (user_ver != TELEMETRY_DB_USER_VERSION)
        return TELEMETRY_ID_WRONG;
    return TELEMETRY_ID_MATCH;
}

bool telemetry_db_configure(struct node_db *tdb, bool memory)
{
    return aux_db_configure(tdb, memory, "telemetry",
        "PRAGMA synchronous=NORMAL;PRAGMA cache_size=-2048;PRAGMA mmap_size=0;"
        "PRAGMA wal_autocheckpoint=1000;PRAGMA journal_size_limit=16777216;"
        "PRAGMA temp_store=MEMORY;PRAGMA foreign_keys=ON");
}

bool create_telemetry_schema(struct node_db *tdb, bool fresh)
{
    if (!fresh) {
        int user_objs = mesh_query_int(tdb->db,
            "SELECT count(*) FROM main.sqlite_schema "
            "WHERE sql IS NOT NULL AND name NOT LIKE 'sqlite_%'");
        int extras = mesh_query_int(tdb->db,
            "SELECT count(*) FROM main.sqlite_schema "
            "WHERE type IN ('trigger','view')");
        bool ok = user_objs == (int)(sizeof(TELEMETRY_SCHEMA) / sizeof(*TELEMETRY_SCHEMA)) &&
                  extras == 0 &&
                  mesh_schema_has_ddl(tdb->db, TELEMETRY_SCHEMA[0]) &&
                  mesh_schema_has_ddl(tdb->db, TELEMETRY_SCHEMA[1]);
        if (!ok)
            LOG_FAIL("db", "telemetry database: incompatible or unexpected schema");
        return true;
    }
    char stamp[128];
    int n = snprintf(stamp, sizeof(stamp),
                     "PRAGMA main.application_id=%u;PRAGMA main.user_version=%d",
                     (unsigned)TELEMETRY_DB_APPLICATION_ID,
                     TELEMETRY_DB_USER_VERSION);
    if (n < 0 || (size_t)n >= sizeof(stamp))
        LOG_FAIL("db", "telemetry database: stamp SQL overflow");
    if (!node_db_exec(tdb, "BEGIN IMMEDIATE"))
        return false; // raw-return-ok:node_db_exec logs the SQLite failure
    bool ok = node_db_exec(tdb, TELEMETRY_SCHEMA[0]) &&
              node_db_exec(tdb, TELEMETRY_SCHEMA[1]) &&
              node_db_exec(tdb, stamp) &&
              node_db_exec(tdb, "COMMIT");
    if (!ok) {
        (void)node_db_exec(tdb, "ROLLBACK");
        LOG_FAIL("db", "telemetry database: schema initialization failed");
    }
    return true;
}

static bool legacy_obs_schema_match(sqlite3 *db, const char *type,
                                    const char *name, const char *expected_ddl,
                                    sqlite3_int64 *rootpage_out)
{
    static const char sql[] =
        "SELECT sql, rootpage FROM main.sqlite_schema "
        "WHERE type=?1 AND name=?2 AND tbl_name='peer_chain_observations'";
    sqlite3_stmt *st = NULL;
    bool ok = sqlite3_prepare_v2(db, sql, -1, &st, NULL) == SQLITE_OK &&
              sqlite3_bind_text(st, 1, type, -1, SQLITE_STATIC) == SQLITE_OK &&
              sqlite3_bind_text(st, 2, name, -1, SQLITE_STATIC) == SQLITE_OK &&
              ar_step_checked(st, "legacy telemetry schema read", NULL) == ZCL_STEP_ROW;
    if (ok) {
        const unsigned char *text = sqlite3_column_text(st, 0);
        sqlite3_int64 rp = sqlite3_column_int64(st, 1);
        ok = text != NULL && strcmp((const char *)text, expected_ddl) == 0 && rp > 1;
        if (ok)
            *rootpage_out = rp;
    }
    if (ok)
        ok = ar_step_checked(st, "legacy telemetry schema end", NULL) == ZCL_STEP_DONE;
    if (sqlite3_finalize(st) != SQLITE_OK)
        ok = false;
    return ok;
}

static bool legacy_obs_roots_distinct(sqlite3 *db, sqlite3_int64 table_root,
                                      sqlite3_int64 index_root)
{
    if (table_root <= 1 || index_root <= 1 || table_root == index_root)
        return false;
    sqlite3_stmt *st = NULL;
    bool ok = sqlite3_prepare_v2(db,
        "SELECT count(*) FROM main.sqlite_schema WHERE rootpage IN (?1, ?2)",
        -1, &st, NULL) == SQLITE_OK &&
        sqlite3_bind_int64(st, 1, table_root) == SQLITE_OK &&
        sqlite3_bind_int64(st, 2, index_root) == SQLITE_OK &&
        ar_step_checked(st, "legacy telemetry roots", NULL) == ZCL_STEP_ROW &&
        sqlite3_column_int64(st, 0) == 2;
    if (sqlite3_finalize(st) != SQLITE_OK)
        ok = false;
    return ok;
}

static bool legacy_obs_no_dependents(sqlite3 *db)
{
    int owned = mesh_query_int(db,
        "SELECT count(*) FROM main.sqlite_schema "
        "WHERE tbl_name='peer_chain_observations' COLLATE NOCASE");
    int main_trig_view = mesh_query_int(db,
        "SELECT count(*) FROM main.sqlite_schema "
        "WHERE type IN ('trigger','view') AND "
        "(tbl_name='peer_chain_observations' COLLATE NOCASE OR "
        "instr(lower(coalesce(sql,'')),'peer_chain_observations')>0)");
    int temp_trig_view = mesh_query_int(db,
        "SELECT count(*) FROM sqlite_temp_schema "
        "WHERE type IN ('trigger','view') AND "
        "(tbl_name='peer_chain_observations' COLLATE NOCASE OR "
        "instr(lower(coalesce(sql,'')),'peer_chain_observations')>0)");
    int fk_deps = mesh_query_int(db,
        "SELECT count(*) FROM main.sqlite_schema m "
        "JOIN pragma_foreign_key_list(m.name) fk "
        "WHERE m.type='table' AND lower(fk.\"table\")='peer_chain_observations'");
    return owned == 2 && main_trig_view == 0 && temp_trig_view == 0 && fk_deps == 0;
}

static bool legacy_obs_btree_intact(sqlite3 *db)
{
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(db,
            "PRAGMA main.integrity_check(peer_chain_observations)",
            -1, &st, NULL) != SQLITE_OK)
        return false;
    bool ok = false;
    if (ar_step_checked(st, "legacy telemetry integrity", NULL) == ZCL_STEP_ROW) {
        const unsigned char *text = sqlite3_column_text(st, 0);
        int bytes = sqlite3_column_bytes(st, 0);
        ok = text != NULL && bytes == 2 && memcmp(text, "ok", 2) == 0 &&
             ar_step_checked(st, "legacy telemetry integrity end", NULL) == ZCL_STEP_DONE;
    }
    if (sqlite3_finalize(st) != SQLITE_OK)
        ok = false;
    return ok;
}

static bool legacy_obs_validate(sqlite3 *db)
{
    sqlite3_int64 table_root = 0, index_root = 0;
    if (!legacy_obs_schema_match(db, "table", "peer_chain_observations",
                                 TELEMETRY_OBS_TABLE_DDL, &table_root) ||
        !legacy_obs_schema_match(db, "index", "idx_peer_chain_obs_observed_at",
                                 TELEMETRY_OBS_INDEX_DDL, &index_root) ||
        !legacy_obs_roots_distinct(db, table_root, index_root) ||
        !legacy_obs_no_dependents(db)) {
        LOG_ERROR("db", "node.db legacy peer_chain_observations failed safety "
                  "validation (DDL, distinct roots, or dependents); refusing "
                  "open without quarantining node.db");
        return false;
    }
    if (!legacy_obs_btree_intact(db)) {
        LOG_ERROR("db", "node.db legacy peer_chain_observations B-tree is "
                  "corrupt; refusing open before quick_check without "
                  "quarantining node.db (run peer_chain_recovery first)");
        return false;
    }
    return true;
}

bool node_db_legacy_telemetry_gate(struct node_db *ndb)
{
    if (!ndb || !ndb->db)
        LOG_FAIL("db", "node.db legacy telemetry gate requires an open handle");
    int present = mesh_query_int(ndb->db,
        "SELECT count(*) FROM main.sqlite_schema "
        "WHERE name COLLATE NOCASE IN "
        "('peer_chain_observations','idx_peer_chain_obs_observed_at')");
    if (present == 0)
        return true;
    if (present != 2) {
        LOG_ERROR("db", "node.db legacy peer_chain_observations schema is "
                  "incomplete or unreadable (count=%d); refusing open without "
                  "quarantining node.db", present);
        return false;
    }
    return legacy_obs_validate(ndb->db); // raw-return-ok:validate logs the refusal
}
