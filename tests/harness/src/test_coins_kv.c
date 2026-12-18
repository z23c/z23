/* Unit tests for coins_kv — the reducer's canonical UTXO set as a `coins` table
 * IN progress.kv. The load-bearing assertion is ATOMICITY: a coins mutation runs
 * on the progress.kv handle and therefore honors the caller's enclosing
 * transaction (rollback leaves the set unchanged). That is the entire point of
 * the move — coins commit or roll back together with the stage cursor, closing
 * the tip-wedge tear class (docs/node/tip-durability-collapse.md). */

#include "test/test_core.h"

#include "chain/checkpoints.h"
#include "coins/coins_view.h"
#include "core/uint256.h"
#include "primitives/transaction.h"
#include "script/script.h"
#include "storage/coins_kv.h"
#include "storage/coins_kv_dump.h"
#include "storage/progress_store.h"

#include <sqlite3.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define CK_CHECK(name, expr) do {                                       \
    if (expr) { printf("  coins_kv: %s... OK\n", (name)); }             \
    else { printf("  coins_kv: %s... FAIL\n", (name)); failures++; }    \
} while (0)

static struct uint256 ck_txid(uint8_t tag)
{
    struct uint256 t; uint256_set_null(&t);
    t.data[0] = tag; t.data[1] = 0xC0; t.data[31] = 0x99;
    return t;
}

/* Seed the clean four-coin anchor set (all at/below `a_fix`); true only when
 * every add lands. */
static bool ck_anchor_seed_clean_set(sqlite3 *db, const struct uint256 *a,
                                     const struct uint256 *b,
                                     const struct uint256 *c, int32_t a_fix,
                                     const uint8_t *sc_a, size_t sc_a_len,
                                     const uint8_t *sc_b, size_t sc_b_len)
{
    return coins_kv_add(db, a->data, 0, 5000, a_fix, true,  sc_a, sc_a_len)
        && coins_kv_add(db, a->data, 1, 6000, a_fix, true,  sc_b, sc_b_len)
        && coins_kv_add(db, b->data, 0, 7000, a_fix - 1, false, sc_a, sc_a_len)
        && coins_kv_add(db, c->data, 0, 8000, a_fix - 2, false, NULL, 0);
}

/* Spend outpoint 0 of `txid` and re-add it with the given fields; true only
 * when both writes land. */
static bool ck_anchor_spend_readd(sqlite3 *db, const struct uint256 *txid,
                                  int64_t value, int32_t height,
                                  const uint8_t *script, size_t script_len)
{
    return coins_kv_spend(db, txid->data, 0) &&
           coins_kv_add(db, txid->data, 0, value, height, false,
                        script, script_len);
}

/* The anchor-proof predicate: the root equals the checkpoint hash and the
 * live coin count equals the checkpoint count. */
static bool ck_anchor_proven(const uint8_t root[32],
                             const struct sha3_utxo_checkpoint *cpp,
                             sqlite3 *db)
{
    return memcmp(root, cpp->sha3_hash, 32) == 0 &&
           coins_kv_count(db) == (int64_t)cpp->utxo_count;
}

/* ── anchor-coin byte-flip detected by the SHA3 UTXO commitment ──
 *
 * Flipping the value or scriptPubKey of one coin at/below the anchor is not
 * seen by reducer_frontier_compute_hstar (it reads *_log columns only); the
 * detector is the SHA3 UTXO commitment compared against the compiled
 * checkpoint sha3_hash, the `anchor_proven` predicate of
 * boot_refold_from_anchor_reset (engine/composition/src/boot_refold_staged.c).
 * The clean set's commitment is installed as the checkpoint override; the
 * flipped set must fail it (memcmp != 0). The predicate is asserted, never
 * the _exit side effect. */
static int ck_case_anchor_coin_byte_flip(void)
{
    int failures = 0;
    char dir[256];
    test_make_tmpdir(dir, sizeof(dir), "coins_kv_anchor_flip", "main");

    CK_CHECK("anchor-flip: progress_store opens", progress_store_open(dir));
    sqlite3 *db = progress_store_db();
    CK_CHECK("anchor-flip: db handle", db != NULL);
    CK_CHECK("anchor-flip: ensure_schema", coins_kv_ensure_schema(db));

    /* A small deterministic anchor coin set, all at/below a fixture anchor
     * height A_fix. */
    const int32_t a_fix = 100;
    struct uint256 a = ck_txid(0x11), b = ck_txid(0x22), c = ck_txid(0x33);
    uint8_t sc_a[4] = {0xA0, 0xA1, 0xA2, 0xA3};
    uint8_t sc_b[2] = {0xB0, 0xB1};
    bool seeded = ck_anchor_seed_clean_set(db, &a, &b, &c, a_fix, sc_a,
                                           sizeof(sc_a), sc_b, sizeof(sc_b));
    CK_CHECK("anchor-flip: clean anchor set seeded", seeded);

    /* The clean set IS the trusted anchor: its commitment + count become the
     * (overridden) compiled checkpoint. cp must outlive the override (function
     * scope). */
    uint8_t root_clean[32] = {0};
    int64_t count_clean = coins_kv_count(db);
    bool root_ok = coins_kv_commitment(db, root_clean) == 0;
    CK_CHECK("anchor-flip: clean commitment computes", root_ok && count_clean == 4);

    struct sha3_utxo_checkpoint cp;
    memset(&cp, 0, sizeof(cp));
    cp.height = a_fix;
    memcpy(cp.sha3_hash, root_clean, 32);
    cp.utxo_count = (uint64_t)count_clean;
    cp.total_supply = 5000 + 6000 + 7000 + 8000;
    checkpoints_set_sha3_override_for_test(&cp);

    const struct sha3_utxo_checkpoint *cpp = get_sha3_utxo_checkpoint();
    CK_CHECK("anchor-flip: override installed", cpp != NULL);

    /* A. CLEAN set passes the anchor proof (gate is reachable, not vacuous). */
    if (cpp) {
        uint8_t root_now[32] = {0};
        bool now_ok = coins_kv_commitment(db, root_now) == 0;
        CK_CHECK("anchor-flip: A clean == checkpoint",
                 now_ok && ck_anchor_proven(root_now, cpp, db));

        /* B. VALUE byte-flip on one coin at the anchor -> anchor proof REFUSED.
         * Spend + re-add with a flipped value (same primitives the live mutation
         * uses). */
        bool flipped = ck_anchor_spend_readd(db, &b, 7001, a_fix - 1,
                                             sc_a, sizeof(sc_a));
        uint8_t root_flipped[32] = {0};
        bool flip_root_ok = coins_kv_commitment(db, root_flipped) == 0;
        bool anchor_proven = ck_anchor_proven(root_flipped, cpp, db);
        CK_CHECK("anchor-flip: B value flip FAILS the SHA3 gate",
                 flipped && flip_root_ok &&
                 memcmp(root_flipped, cpp->sha3_hash, 32) != 0 &&
                 !anchor_proven);

        /* Restore the clean value before the script sub-case. */
        bool restored = ck_anchor_spend_readd(db, &b, 7000, a_fix - 1,
                                              sc_a, sizeof(sc_a));
        uint8_t root_restored[32] = {0};
        CK_CHECK("anchor-flip: restore clean value",
                 restored && coins_kv_commitment(db, root_restored) == 0 &&
                 memcmp(root_restored, cpp->sha3_hash, 32) == 0);

        /* C. scriptPubKey byte-flip (same length, one byte changed) -> also
         * REFUSED. */
        uint8_t sc_a_mut[4] = {0xA0, 0xA1, 0xA2, 0xFF};  /* last byte changed */
        bool spk_flipped = ck_anchor_spend_readd(db, &b, 7000, a_fix - 1,
                                                 sc_a_mut, sizeof(sc_a_mut));
        uint8_t root_spk[32] = {0};
        CK_CHECK("anchor-flip: C script flip FAILS the SHA3 gate",
                 spk_flipped && coins_kv_commitment(db, root_spk) == 0 &&
                 memcmp(root_spk, cpp->sha3_hash, 32) != 0);
    }

    /* NAMED-BLOCKER tie-in: on `!anchor_proven` the boot anchor-seed gate emits
     * EV_BOOT_VALIDATION_FAILED ("check=refold_from_anchor anchor_h=<A> reseed
     * anchor set mismatch ...") then _exit(EXIT_FAILURE)
     * (boot_refold_staged.c:338-354). The unit-level invariant is exactly the
     * refused predicate above; the _exit side is covered by the named-blocker
     * string, not re-exercised here (it would terminate the test process). The
     * forked-child _exit path is covered by test_refold_from_anchor_fatal. */

    checkpoints_reset_sha3_override_for_test();
    progress_store_close();
    return failures;
}

static bool ck_stamp_present(sqlite3 *db)
{
    uint8_t v = 0; size_t n = 0; bool found = false;
    return progress_meta_get(db, COINS_KV_MIGRATION_COMPLETE_KEY, &v, sizeof(v),
                             &n, &found) && found && n == 1 && v == 1;
}

/* Build a source db FILE holding a `utxos` table (the shape
 * coins_kv_seed_from_node_db copies from) with three coins whose newest is at
 * `top_h`. Returns the equivalent coins set's SHA3 commitment + count. */
static bool ck_write_utxos_source(const char *path, int32_t top_h,
                                  uint8_t root_out[32], int64_t *count_out)
{
    sqlite3 *src = NULL;
    if (sqlite3_open(path, &src) != SQLITE_OK)
        return false;
    struct uint256 a = ck_txid(0x41), b = ck_txid(0x42), c = ck_txid(0x43);
    uint8_t sc[3] = {0xC1, 0xC2, 0xC3};
    bool ok = coins_kv_ensure_schema(src) &&
              coins_kv_add(src, a.data, 0, 4000, top_h,     true,  sc, sizeof(sc)) &&
              coins_kv_add(src, b.data, 0, 5000, top_h - 1, false, sc, sizeof(sc)) &&
              coins_kv_add(src, c.data, 0, 6000, top_h - 2, false, NULL, 0) &&
              coins_kv_commitment(src, root_out) == 0;
    if (count_out) *count_out = coins_kv_count(src);
    /* coins_kv_seed_from_node_db copies from coinssrc.utxos; rename to match. */
    ok = ok && sqlite3_exec(src, "ALTER TABLE coins RENAME TO utxos",
                            NULL, NULL, NULL) == SQLITE_OK;
    sqlite3_close(src);
    return ok;
}

/* Ensure the destination schema, seed `db` from the `src` node-db file, and
 * report whether exactly `expected` coins landed with the migration stamp
 * present. */
static bool ck_seed_lands_with_count_and_stamp(sqlite3 *db, const char *src,
                                               int64_t expected)
{
    bool ok = db && coins_kv_ensure_schema(db) &&
              coins_kv_seed_from_node_db(db, src);
    return ok && coins_kv_count(db) == expected && ck_stamp_present(db);
}

/* ── Bootstrap-seed checkpoint-content gate ──
 *
 * A seed reaching the compiled SHA3 checkpoint height must reproduce
 * cp->sha3_hash + cp->utxo_count; a full-tip seed (max height above
 * cp->height) is not gated. The verdict predicate is asserted for all three
 * outcomes and the real seed path for MATCH + NOT_CHECKED; the MISMATCH _exit
 * is asserted only as the predicate. */
static int ck_case_seed_checkpoint_gate(void)
{
    int failures = 0;

    /* Part 1 — verdict predicate over a directly-built coins set. */
    {
        char dir[256];
        test_make_tmpdir(dir, sizeof(dir), "coins_kv_ckpt_verdict", "main");
        CK_CHECK("ckpt-gate: progress_store opens", progress_store_open(dir));
        sqlite3 *db = progress_store_db();
        CK_CHECK("ckpt-gate: schema", db && coins_kv_ensure_schema(db));

        const int32_t H = 500;
        struct uint256 a = ck_txid(0x51), b = ck_txid(0x52), c = ck_txid(0x53);
        uint8_t sc[3] = {0xD1, 0xD2, 0xD3};
        bool seeded =
            coins_kv_add(db, a.data, 0, 4000, H,     true,  sc, sizeof(sc)) &&
            coins_kv_add(db, b.data, 0, 5000, H - 1, false, sc, sizeof(sc)) &&
            coins_kv_add(db, c.data, 0, 6000, H - 2, false, NULL, 0);
        CK_CHECK("ckpt-gate: clean set seeded (MAX height == H)", seeded);

        uint8_t root[32] = {0};
        int64_t count = coins_kv_count(db);
        CK_CHECK("ckpt-gate: commitment computes",
                 coins_kv_commitment(db, root) == 0);

        struct sha3_utxo_checkpoint cp;
        memset(&cp, 0, sizeof(cp));
        cp.height = H;
        memcpy(cp.sha3_hash, root, 32);
        cp.utxo_count = (uint64_t)count;
        checkpoints_set_sha3_override_for_test(&cp);

        /* A. Clean set at cp->height reproduces the checkpoint -> MATCH. */
        CK_CHECK("ckpt-gate: A clean set -> MATCH",
                 coins_kv_seed_checkpoint_verdict(db) == COINS_KV_CHECKPOINT_MATCH);

        /* B. Value flip at cp->height (MAX still H) -> MISMATCH (the _exit
         * trigger; we assert the predicate, never the process-killing side). */
        bool flipped = coins_kv_spend(db, b.data, 0) &&
                       coins_kv_add(db, b.data, 0, 5001, H - 1, false, sc, sizeof(sc));
        CK_CHECK("ckpt-gate: B state-wrong set -> MISMATCH",
                 flipped &&
                 coins_kv_seed_checkpoint_verdict(db) == COINS_KV_CHECKPOINT_MISMATCH);

        /* Restore the clean value, then push the set ABOVE cp->height. */
        bool restored = coins_kv_spend(db, b.data, 0) &&
                        coins_kv_add(db, b.data, 0, 5000, H - 1, false, sc, sizeof(sc));
        CK_CHECK("ckpt-gate: restore clean set -> MATCH again",
                 restored &&
                 coins_kv_seed_checkpoint_verdict(db) == COINS_KV_CHECKPOINT_MATCH);

        /* C. A coin above cp->height -> the set no longer claims to be the
         * checkpoint state -> NOT_CHECKED (invisible for full-tip seeds). */
        struct uint256 d = ck_txid(0x54);
        bool above = coins_kv_add(db, d.data, 0, 7000, H + 5, false, sc, sizeof(sc));
        CK_CHECK("ckpt-gate: C set above cp->height -> NOT_CHECKED",
                 above &&
                 coins_kv_seed_checkpoint_verdict(db) == COINS_KV_CHECKPOINT_NOT_CHECKED);

        checkpoints_reset_sha3_override_for_test();
        /* With no compiled checkpoint the gate never fires. */
        CK_CHECK("ckpt-gate: no checkpoint -> NOT_CHECKED",
                 coins_kv_seed_checkpoint_verdict(db) == COINS_KV_CHECKPOINT_NOT_CHECKED);

        progress_store_close();
        test_cleanup_tmpdir(dir);
    }

    /* Part 2 — the real seed path (coins_kv_seed_from_node_db) passes a
     * checkpoint-matching seed and is invisible to a non-checkpoint seed. */
    {
        char dir[256];
        test_make_tmpdir(dir, sizeof(dir), "coins_kv_ckpt_seed", "main");
        const int32_t H = 800;

        char src_match[320], src_other[320];
        snprintf(src_match, sizeof(src_match), "%s/match.db", dir);
        snprintf(src_other, sizeof(src_other), "%s/other.db", dir);

        uint8_t root[32] = {0};
        int64_t count = 0;
        CK_CHECK("ckpt-seed: matching source written",
                 ck_write_utxos_source(src_match, H, root, &count));
        /* A different source whose newest coin is well above the checkpoint. */
        uint8_t root_other[32] = {0};
        int64_t count_other = 0;
        CK_CHECK("ckpt-seed: non-checkpoint source written",
                 ck_write_utxos_source(src_other, H + 10, root_other, &count_other));

        struct sha3_utxo_checkpoint cp;
        memset(&cp, 0, sizeof(cp));
        cp.height = H;
        memcpy(cp.sha3_hash, root, 32);
        cp.utxo_count = (uint64_t)count;
        checkpoints_set_sha3_override_for_test(&cp);

        /* MATCH: the seed reaches cp->height and reproduces the commitment. */
        {
            char d1[256];
            test_make_tmpdir(d1, sizeof(d1), "coins_kv_ckpt_seed_match", "main");
            CK_CHECK("ckpt-seed: dest opens (match)", progress_store_open(d1));
            sqlite3 *db = progress_store_db();
            CK_CHECK("ckpt-seed: matching seed passes the gate + stamps",
                     ck_seed_lands_with_count_and_stamp(db, src_match, count));
            progress_store_close();
            test_cleanup_tmpdir(d1);
        }

        /* NOT_CHECKED: a full-tip-style seed (max height above cp->height) is
         * not gated — it must NOT _exit and must seed normally. */
        {
            char d2[256];
            test_make_tmpdir(d2, sizeof(d2), "coins_kv_ckpt_seed_other", "main");
            CK_CHECK("ckpt-seed: dest opens (non-checkpoint)", progress_store_open(d2));
            sqlite3 *db = progress_store_db();
            CK_CHECK("ckpt-seed: non-checkpoint seed is invisible (passes)",
                     ck_seed_lands_with_count_and_stamp(db, src_other, count_other));
            progress_store_close();
            test_cleanup_tmpdir(d2);
        }

        checkpoints_reset_sha3_override_for_test();
        test_cleanup_tmpdir(dir);
    }

    return failures;
}

static bool ck_file_exists(const char *path)
{
    FILE *f = fopen(path, "rb");
    if (!f) return false;
    fclose(f);
    return true;
}

/* Seed a fresh destination store at `dst` from `src`; returns the seed verdict
 * (false when the destination cannot be opened). */
static bool ck_seed_into_fresh_dest(const char *dst, const char *src)
{
    sqlite3 *db = NULL;
    if (sqlite3_open(dst, &db) != SQLITE_OK) {
        sqlite3_close(db);
        return false;
    }
    bool r = coins_kv_seed_from_node_db(db, src);
    sqlite3_close(db);
    return r;
}

/* A refused seed must not create the source path, must leave an existing
 * source byte-identical, and a good seed must still work. */
static int ck_case_seed_refusal_no_create(void)
{
    int failures = 0;
    char dir[256];
    test_make_tmpdir(dir, sizeof(dir), "coins_kv_seed_refuse", "main");
    char missing[320], junk[320], good[320], dst[320];
    snprintf(missing, sizeof(missing), "%s/missing_node.db", dir);
    snprintf(junk, sizeof(junk), "%s/junk_node.db", dir);
    snprintf(good, sizeof(good), "%s/good_node.db", dir);

    snprintf(dst, sizeof(dst), "%s/dst_missing.db", dir);
    CK_CHECK("seed of a missing source is refused",
             !ck_seed_into_fresh_dest(dst, missing));
    CK_CHECK("refused seed of a missing path leaves no file",
             !ck_file_exists(missing));

    static const char payload[] = "not a sqlite database, keep every byte\n";
    FILE *f = fopen(junk, "wb");
    CK_CHECK("junk source written",
             f && fwrite(payload, 1, sizeof(payload), f) == sizeof(payload));
    if (f) fclose(f);
    snprintf(dst, sizeof(dst), "%s/dst_junk.db", dir);
    CK_CHECK("seed of a non-database source is refused",
             !ck_seed_into_fresh_dest(dst, junk));
    char back[sizeof(payload) + 8] = {0};
    f = fopen(junk, "rb");
    size_t got = f ? fread(back, 1, sizeof(back), f) : 0;
    if (f) fclose(f);
    CK_CHECK("refused seed of an existing file keeps every byte",
             got == sizeof(payload) && memcmp(back, payload, sizeof(payload)) == 0);

    uint8_t root[32];
    int64_t n = 0;
    CK_CHECK("good source built", ck_write_utxos_source(good, 100, root, &n));
    snprintf(dst, sizeof(dst), "%s/dst_good.db", dir);
    sqlite3 *db = NULL;
    CK_CHECK("good destination opens", sqlite3_open(dst, &db) == SQLITE_OK);
    CK_CHECK("good seed still lands", ck_seed_lands_with_count_and_stamp(db, good, 3));
    sqlite3_close(db);

    test_cleanup_tmpdir(dir);
    return failures;
}

/* Exact-field check on a get_coins read of the t1 fixture: at least two
 * outputs, coinbase, height 100, values 5000/6000 and both scripts equal to
 * sc0/sc1. */
static bool ck_get_coins_t1_fields_exact(const struct coins *c,
                                         const unsigned char *sc0,
                                         size_t sc0_len,
                                         const unsigned char *sc1,
                                         size_t sc1_len)
{
    return c->num_vout >= 2 && c->is_coinbase && c->height == 100
        && c->vout[0].value == 5000 && c->vout[1].value == 6000
        && c->vout[0].script_pub_key.size == sc0_len
        && memcmp(c->vout[0].script_pub_key.data, sc0, sc0_len) == 0
        && c->vout[1].script_pub_key.size == sc1_len
        && memcmp(c->vout[1].script_pub_key.data, sc1, sc1_len) == 0;
}

static int ck_case_dump_utxos_pages(sqlite3 *ddb)
{
    int failures = 0;
    struct coins_kv_dump_filter f;
    memset(&f, 0, sizeof(f));
    f.limit = 2;
    struct coins_kv_dump_page p1;
    struct zcl_result r1 = coins_kv_dump_utxos(ddb, &f, &p1);
    CK_CHECK("dump page 1 ok", r1.ok && p1.count == 2 && p1.truncated);
    bool p1_sorted = p1.count == 2 && p1.entries[0].vout == 0 && p1.entries[0].is_coinbase &&
                     p1.entries[1].vout == 1 && !p1.entries[1].is_coinbase;
    CK_CHECK("dump page 1 sorted (a.0, a.1)", p1_sorted);
    uint8_t expect_sc[4] = { 0x76, 0xa9, 0x14, 0x01 };
    bool p1_script = p1.count == 2 && p1.entries[0].script_len == 4 &&
                     p1.entries[0].script &&
                     memcmp(p1.entries[0].script, expect_sc, 4) == 0;
    CK_CHECK("dump page 1 carries script_pubkey bytes", p1_script);

    f.has_after = true;
    memcpy(f.after_txid, p1.last_txid, 32);
    f.after_vout = p1.last_vout;
    struct coins_kv_dump_page p2;
    struct zcl_result r2 = coins_kv_dump_utxos(ddb, &f, &p2);
    CK_CHECK("dump page 2 ok", r2.ok && p2.count == 2 && !p2.truncated);
    bool p2_vals = p2.count == 2 && p2.entries[0].value == 3000 && p2.entries[1].value == 4000;
    CK_CHECK("dump page 2 values (3000, 4000)", p2_vals);
    coins_kv_dump_page_free(&p1);
    coins_kv_dump_page_free(&p2);
    return failures;
}

static int ck_case_dump_utxos_filters(sqlite3 *ddb, const struct uint256 *b)
{
    int failures = 0;
    struct coins_kv_dump_filter f;
    memset(&f, 0, sizeof(f));
    f.has_min_height = true; f.min_height = 15;
    f.has_max_height = true; f.max_height = 25;
    struct coins_kv_dump_page ph;
    struct zcl_result rh = coins_kv_dump_utxos(ddb, &f, &ph);
    bool h_ok = rh.ok && ph.count == 1 && !ph.truncated &&
                ph.entries[0].height == 20 && ph.entries[0].value == 3000;
    CK_CHECK("dump height range ok", h_ok);
    coins_kv_dump_page_free(&ph);

    char bhex[65], bpfx[7];
    uint256_get_hex(b, bhex);
    for (size_t i = 0; i < 6; i++)
        bpfx[i] = (bhex[i] >= 'a' && bhex[i] <= 'f') ? (char)(bhex[i] - 'a' + 'A') : bhex[i];
    bpfx[6] = '\0';
    memset(&f, 0, sizeof(f));
    f.txid_prefix = bpfx;
    struct coins_kv_dump_page pp;
    struct zcl_result rp = coins_kv_dump_utxos(ddb, &f, &pp);
    CK_CHECK("dump uppercase txid_prefix ok", rp.ok && pp.count == 1 && pp.entries[0].value == 3000);
    coins_kv_dump_page_free(&pp);

    memset(&f, 0, sizeof(f));
    f.has_min_height = true; f.min_height = 500;
    f.limit = COINS_KV_DUMP_MAX_LIMIT + 500u;
    struct coins_kv_dump_page pe;
    struct zcl_result re = coins_kv_dump_utxos(ddb, &f, &pe);
    CK_CHECK("dump empty page ok", re.ok && pe.count == 0 && !pe.truncated && pe.entries == NULL);
    coins_kv_dump_page_free(&pe);
    return failures;
}

static int ck_case_dump_utxos(void)
{
    int failures = 0;
    char ddir[256];
    CK_CHECK("dump test mkdtemp", test_mkdtemp(ddir, sizeof(ddir), "ckv_dump") != NULL);
    if (!ddir[0] || !progress_store_open(ddir))
        return failures + 1;
    sqlite3 *ddb = progress_store_db();
    CK_CHECK("dump ensure schema", coins_kv_ensure_schema(ddb));
    struct uint256 a = ck_txid(0x10), b = ck_txid(0x20), c = ck_txid(0x30);
    b.data[31] = 0xab; b.data[30] = 0xcd;
    uint8_t s[4] = { 0x76, 0xa9, 0x14, 0x01 };
    bool seeded = coins_kv_add(ddb, a.data, 0, 1000, 10, true, s, sizeof(s)) &&
                  coins_kv_add(ddb, a.data, 1, 2000, 10, false, s, sizeof(s)) &&
                  coins_kv_add(ddb, b.data, 0, 3000, 20, false, s, sizeof(s)) &&
                  coins_kv_add(ddb, c.data, 0, 4000, 30, false, s, sizeof(s));
    CK_CHECK("dump seed 4 utxos", seeded);

    failures += ck_case_dump_utxos_pages(ddb);
    failures += ck_case_dump_utxos_filters(ddb, &b);

    /* Verify non-blocking pinned WAL view reads consistent rows. */
    struct coins_kv_wal_view pv;
    CK_CHECK("pinned WAL view opens on disk db", coins_kv_wal_view_open(&pv));
    if (pv.db) {
        struct coins_kv_dump_filter pf;
        struct coins_kv_dump_page ppage;
        memset(&pf, 0, sizeof(pf));
        pf.limit = 10;
        struct zcl_result prr = coins_kv_dump_utxos(pv.db, &pf, &ppage);
        CK_CHECK("pinned WAL view dumps all 4 seeded utxos",
                 prr.ok && ppage.count == 4 && !ppage.truncated);
        coins_kv_dump_page_free(&ppage);
        coins_kv_wal_view_close(&pv);
    }

    struct coins_kv_dump_filter f;
    struct coins_kv_dump_page pp;
    memset(&f, 0, sizeof(f));
    f.txid_prefix = "zzzz";
    CK_CHECK("dump non-hex prefix refused", !coins_kv_dump_utxos(ddb, &f, &pp).ok);
    memset(&f, 0, sizeof(f));
    f.has_min_height = true; f.min_height = -1;
    CK_CHECK("dump negative min_height refused", !coins_kv_dump_utxos(ddb, &f, &pp).ok);
    memset(&f, 0, sizeof(f));
    f.has_min_height = true; f.min_height = 30;
    f.has_max_height = true; f.max_height = 10;
    CK_CHECK("dump inverted height range refused", !coins_kv_dump_utxos(ddb, &f, &pp).ok);
    progress_store_close();
    return failures;
}

struct ck_nonempty_trace {
    bool saw_count_star;
    bool saw_limit_one;
};

static int ck_nonempty_trace_cb(unsigned mask, void *ctx, void *p, void *x)
{
    (void)mask;
    (void)p;
    struct ck_nonempty_trace *tr = ctx;
    const char *sql = x;
    if (tr && sql) {
        if (strstr(sql, "COUNT(") != NULL || strstr(sql, "count(") != NULL)
            tr->saw_count_star = true;
        if (strstr(sql, "SELECT 1 FROM coins LIMIT 1") != NULL)
            tr->saw_limit_one = true;
    }
    return 0;
}

static int ck_case_is_nonempty_limit_one(void)
{
    int failures = 0;
    CK_CHECK("is_nonempty(NULL) fails closed (-1)",
             coins_kv_is_nonempty(NULL) == -1);

    char dir[256];
    test_make_tmpdir(dir, sizeof(dir), "coins_kv", "nonempty_limit1");
    progress_store_close();
    CK_CHECK("nonempty: open store", progress_store_open(dir));
    sqlite3 *db = progress_store_db();
    CK_CHECK("nonempty: db open", db != NULL);
    if (!db) {
        test_cleanup_tmpdir(dir);
        return failures;
    }
    CK_CHECK("nonempty: ensure_schema", coins_kv_ensure_schema(db));

    struct ck_nonempty_trace tr = {0};
    sqlite3_trace_v2(db, SQLITE_TRACE_STMT, ck_nonempty_trace_cb, &tr);

    CK_CHECK("is_nonempty empty db == 0", coins_kv_is_nonempty(db) == 0);
    CK_CHECK("is_nonempty empty used LIMIT 1, zero COUNT(*)",
             tr.saw_limit_one && !tr.saw_count_star);

    tr.saw_limit_one = false;
    tr.saw_count_star = false;
    struct uint256 tx = ck_txid(0x7A);
    uint8_t sc[4] = {0x76, 0xa9, 0x14, 0x01};
    CK_CHECK("nonempty: add coin",
             coins_kv_add(db, tx.data, 0, 1234, 5, false, sc, sizeof(sc)));
    CK_CHECK("is_nonempty populated db == 1", coins_kv_is_nonempty(db) == 1);
    CK_CHECK("is_nonempty populated used LIMIT 1, zero COUNT(*)",
             tr.saw_limit_one && !tr.saw_count_star);

    tr.saw_limit_one = false;
    tr.saw_count_star = false;
    CK_CHECK("nonempty: spend coin", coins_kv_spend(db, tx.data, 0));
    CK_CHECK("is_nonempty after spend == 0", coins_kv_is_nonempty(db) == 0);
    CK_CHECK("is_nonempty post-spend used LIMIT 1, zero COUNT(*)",
             tr.saw_limit_one && !tr.saw_count_star);

    sqlite3_trace_v2(db, 0, NULL, NULL);
    progress_store_close();
    test_cleanup_tmpdir(dir);

    /* DB error (missing coins table) must fail closed (-1), never 0. */
    sqlite3 *err_db = NULL;
    CK_CHECK("nonempty: open mem db",
             sqlite3_open(":memory:", &err_db) == SQLITE_OK && err_db != NULL);
    if (err_db) {
        CK_CHECK("is_nonempty missing table fails closed (-1)",
                 coins_kv_is_nonempty(err_db) == -1);
        sqlite3_close(err_db);
    }
    return failures;
}

int test_coins_kv(void);
int test_coins_kv(void)
{
    int failures = 0;
    char dir[256];
    test_make_tmpdir(dir, sizeof(dir), "coins_kv", "main");

    CK_CHECK("progress_store opens", progress_store_open(dir));
    sqlite3 *db = progress_store_db();
    CK_CHECK("db handle", db != NULL);

    /* get before schema -> graceful false (no crash). */
    {
        struct coins c; struct uint256 z = ck_txid(0x01);
        CK_CHECK("get before schema -> false", !coins_kv_get_coins(db, z.data, &c));
        coins_free(&c);
    }

    CK_CHECK("ensure_schema", coins_kv_ensure_schema(db));
    CK_CHECK("ensure_schema idempotent", coins_kv_ensure_schema(db));
    CK_CHECK("count empty == 0", coins_kv_count(db) == 0);

    /* Add a txid with 2 outputs (distinct value/script), height 100, coinbase. */
    struct uint256 t1 = ck_txid(0x11);
    unsigned char sc0[5] = {0xA0,0xA0,0xA0,0xA0,0xA0};
    unsigned char sc1[3] = {0xB1,0xB1,0xB1};
    CK_CHECK("add t1.0", coins_kv_add(db, t1.data, 0, 5000, 100, true,  sc0, sizeof(sc0)));
    CK_CHECK("add t1.1", coins_kv_add(db, t1.data, 1, 6000, 100, true,  sc1, sizeof(sc1)));
    CK_CHECK("count == 2", coins_kv_count(db) == 2);
    CK_CHECK("exists t1.0", coins_kv_exists(db, t1.data, 0));
    CK_CHECK("exists t1.1", coins_kv_exists(db, t1.data, 1));
    CK_CHECK("not exists t1.2", !coins_kv_exists(db, t1.data, 2));

    /* Point-read via get_prevout: same live row, but no sparse coins vector. */
    {
        int64_t value = 0;
        int32_t height = 0;
        bool coinbase = false;
        unsigned char script[2] = {0};
        size_t slen = 0;
        bool got = coins_kv_get_prevout(db, t1.data, 1, &value, script,
                                        sizeof(script), &slen, &height,
                                        &coinbase);
        bool ok = got && value == 6000 && height == 100 && coinbase &&
                  slen == sizeof(sc1) &&
                  memcmp(script, sc1, sizeof(script)) == 0;
        CK_CHECK("get_prevout point-read reports metadata", ok);
        uint64_t prepares_before = coins_kv_prepare_count_thread();
        CK_CHECK("raw get_prevout point-read reports metadata",
                 coins_kv_get_prevout_sqlite(
                     db, t1.data, 1, &value, script, sizeof(script), &slen,
                     &height, &coinbase));
        CK_CHECK("raw get_prevout records one actual prepare",
                 coins_kv_prepare_count_thread() == prepares_before + 1);
        CK_CHECK("get_prevout missing vout -> false",
                 !coins_kv_get_prevout(db, t1.data, 2, NULL, NULL, 0, NULL,
                                       NULL, NULL));
    }

    /* Round-trip via get_coins: values, scripts, height, is_coinbase exact. */
    {
        struct coins c;
        bool ok = coins_kv_get_coins(db, t1.data, &c) &&
                  ck_get_coins_t1_fields_exact(&c, sc0, sizeof(sc0),
                                               sc1, sizeof(sc1));
        CK_CHECK("get_coins round-trip", ok);
        coins_free(&c);
    }

    /* Spend one vout; the other survives; counts/reads reflect it. */
    CK_CHECK("spend t1.0", coins_kv_spend(db, t1.data, 0));
    CK_CHECK("count == 1 after spend", coins_kv_count(db) == 1);
    CK_CHECK("not exists t1.0 after spend", !coins_kv_exists(db, t1.data, 0));
    CK_CHECK("get_prevout spent vout -> false",
             !coins_kv_get_prevout(db, t1.data, 0, NULL, NULL, 0, NULL,
                                   NULL, NULL));
    CK_CHECK("exists t1.1 after spend", coins_kv_exists(db, t1.data, 1));
    {
        struct coins c;
        bool got = coins_kv_get_coins(db, t1.data, &c);
        /* vout0 spent -> null slot; vout1 still live. */
        bool ok = got && c.num_vout >= 2
            && tx_out_is_null(&c.vout[0]) && !tx_out_is_null(&c.vout[1]);
        CK_CHECK("get_coins reflects spend", ok);
        coins_free(&c);
    }

    /* Spend the last vout -> txid has no live outputs -> get_coins false. */
    CK_CHECK("spend t1.1", coins_kv_spend(db, t1.data, 1));
    {
        struct coins c;
        CK_CHECK("get_coins all-spent -> false", !coins_kv_get_coins(db, t1.data, &c));
        coins_free(&c);
    }
    CK_CHECK("count == 0 after all spent", coins_kv_count(db) == 0);

    /* ── ATOMICITY: a coins mutation honors the enclosing txn ──────────── */
    struct uint256 t2 = ck_txid(0x22);
    /* ROLLBACK case: add inside a txn, then roll back -> set unchanged. */
    CK_CHECK("BEGIN (rollback case)",
             sqlite3_exec(db, "BEGIN IMMEDIATE", NULL, NULL, NULL) == SQLITE_OK);
    CK_CHECK("add t2.0 in txn", coins_kv_add(db, t2.data, 0, 7000, 200, false, sc0, sizeof(sc0)));
    CK_CHECK("exists t2.0 inside txn", coins_kv_exists(db, t2.data, 0));
    CK_CHECK("ROLLBACK", sqlite3_exec(db, "ROLLBACK", NULL, NULL, NULL) == SQLITE_OK);
    CK_CHECK("t2.0 GONE after rollback (atomic)", !coins_kv_exists(db, t2.data, 0));
    CK_CHECK("count still 0 after rollback", coins_kv_count(db) == 0);

    /* COMMIT case: same add inside a txn, commit -> persists. */
    CK_CHECK("BEGIN (commit case)",
             sqlite3_exec(db, "BEGIN IMMEDIATE", NULL, NULL, NULL) == SQLITE_OK);
    CK_CHECK("add t2.0 in txn (commit)", coins_kv_add(db, t2.data, 0, 7000, 200, false, sc0, sizeof(sc0)));
    CK_CHECK("COMMIT", sqlite3_exec(db, "COMMIT", NULL, NULL, NULL) == SQLITE_OK);
    CK_CHECK("t2.0 present after commit", coins_kv_exists(db, t2.data, 0));
    CK_CHECK("count == 1 after commit", coins_kv_count(db) == 1);

    progress_store_close();

    /* anchor-coin byte-flip detected by the SHA3 commitment (own store/tmpdir). */
    failures += ck_case_anchor_coin_byte_flip();

    /* bootstrap-seed checkpoint-content gate (own store/tmpdir). */
    failures += ck_case_seed_checkpoint_gate();

    /* refused seed creates no file; good seed still works. */
    failures += ck_case_seed_refusal_no_create();

    /* sorted UTXO dump: height filter, txid prefix filter, and cursor pagination. */
    failures += ck_case_dump_utxos();

    /* O(1) LIMIT 1 non-empty probe without full-table COUNT(*). */
    failures += ck_case_is_nonempty_limit_one();

    return failures;
}
