/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * test_fleet_roster_scan -- the roster scan's rotating window over unproven
 * lines. A stand-in provider accepts a line spelled "G<n>" and refuses any
 * other, so the page sizes here are the real ones and the seals are not. The
 * stored rows are signed board notes. The head tests use signed records in
 * isolated state directories. */

#include "test/windows_compat.h"
#include "test/test_core.h"
#include "base/hex.h"
#include "command/native_fleet.h"
#include "config/boot_fleet_roster.h"
#include "crypto/ed25519.h"
#include "fleet_enrol.h"
#include "kernel/command_registry.h"
#include "models/database.h"
#include "models/fleet_board_post.h"
#include "util/fleet_roster_check.h"
#include "util/fleet_role_check.h"

#include <stdio.h>
#include <string.h>

#define FRS_NOW INT64_C(1800000000)
#define FRS_NEWEST (BOOT_FLEET_ROSTER_SCAN_ROWS / 2)

static bool frs_root_cb(uint8_t root[32], bool *present, bool *manager,
                        void *ctx)
{
    (void)ctx;
    memset(root, 0x71, 32);
    *present = true;
    *manager = false;
    return true;
}

/* "G<n>" is sealed and names the key of n; anything else is not sealed. */
static bool frs_verify_cb(const char *line, const uint8_t root[32],
                          enum zcl_fleet_root_state state, bool require,
                          uint8_t signer[32], uint8_t box[32], bool *sealed,
                          const char **why, void *ctx)
{
    (void)root; (void)state; (void)require; (void)ctx;
    *sealed = line[0] == 'G';
    if (!*sealed) {
        *why = "fleetboard.roster_signature_invalid";
        return false;
    }
    memset(signer, atoi(line + 1) & 0xff, 32);
    memset(box, 0xee, 32);
    return true;
}

static void frs_install(void)
{
    static const struct zcl_fleet_roster_provider provider = {
        .root = frs_root_cb, .verify = frs_verify_cb,
        .name = "fleet-roster-scan-test" };
    zcl_fleet_role_checker_install_permissive_for_testing();
    zcl_fleet_roster_provider_install(&provider);
    boot_fleet_roster_test_reset();
}

static void frs_key(int n, uint8_t key[32])
{
    memset(key, n & 0xff, 32);
}

static void frs_signing_key(int id, uint8_t pubkey[32], uint8_t secret[32])
{
    uint8_t seed[32] = {0};
    seed[0] = (uint8_t)id;
    seed[31] = (uint8_t)(0xa0 + id);
    ed25519_keypair(pubkey, secret, seed);
}

/* One stored roster-shaped row; later calls are newer in the scan's order. */
static bool frs_store(struct node_db *db, int author, const char *text)
{
    uint8_t pk[32], sk[32];
    struct fleet_board_post p;
    frs_signing_key(author, pk, sk);
    memset(&p, 0, sizeof p);
    p.kind = FLEET_BOARD_KIND_NOTE;
    p.created_at = (uint64_t)FRS_NOW;
    p.ttl = FLEET_BOARD_TTL_MAX;
    p.scope = FLEET_BOARD_SCOPE_FLEET;
    (void)snprintf(p.agent, sizeof p.agent, "%s", BOOT_FLEET_ROSTER_AGENT);
    p.text_len = (uint32_t)snprintf(p.text, sizeof p.text, "%s", text);
    bool ok = fleet_board_post_sign(&p, sk, pk) == FLEET_BOARD_OK &&
              db_fleet_board_post_ingest(db, &p, FRS_NOW, NULL) ==
                  FLEET_BOARD_OK;
    boot_fleet_roster_invalidate();
    return ok;
}

static enum boot_fleet_roster_verdict frs_check(struct node_db *db, int n)
{
    uint8_t key[32];
    frs_key(n, key);
    boot_fleet_roster_invalidate();
    return boot_fleet_roster_check(db, key, FRS_NOW + 1000);
}

/* Genuine lines are G<id> with id >= 1; ids stand for members. Lines newest
 * first: `slot[nth]` is the id of the genuine line at that place, 0 for junk. */
static bool frs_fill(struct node_db *db, int total, const int *at,
                     const int *id, size_t n_at)
{
    for (int nth = total - 1; nth >= 0; nth--) {
        char text[24];
        int who = 0;
        for (size_t i = 0; i < n_at; i++)
            if (at[i] == nth)
                who = id[i];
        if (who)
            (void)snprintf(text, sizeof text, "G%d", who);
        else
            (void)snprintf(text, sizeof text, "J%d", nth);
        if (!frs_store(db, 40 + nth / 50, text))
            return false;
    }
    return true;
}

static int test_fleet_roster_scan_offset(void)
{
    int failures = 0;
    struct node_db db;
    bool open = false;
    memset(&db, 0, sizeof db);
    TEST("fleet roster scan: lines a rebuild proves do not move the next "
         "window past a genuine line just beyond it") {
        enum { TOTAL = BOOT_FLEET_ROSTER_SCAN_ROWS + 20, JUST_PAST =
               BOOT_FLEET_ROSTER_SCAN_ROWS };
        /* Three proved among the newest, three in the tail window, and the
         * target the first line the first rebuild does not reach. */
        const int at[] = { 10, 20, 30, FRS_NEWEST + 5, FRS_NEWEST + 50,
                           FRS_NEWEST + 90, JUST_PAST };
        const int id[] = { 1, 2, 3, 4, 5, 6, 7 };
        struct boot_fleet_roster_counts c0, c1;
        ASSERT(node_db_open(&db, ":memory:"));
        open = true;
        frs_install();
        ASSERT(frs_fill(&db, TOTAL, at, id, 7));
        boot_fleet_roster_counts(&c0);
        ASSERT_EQ(frs_check(&db, 1), BOOT_FLEET_ROSTER_MEMBER);
        boot_fleet_roster_counts(&c1);
        ASSERT(c1.verifies - c0.verifies <= BOOT_FLEET_ROSTER_SCAN_ROWS);
        uint8_t late[32];
        frs_key(7, late);
        ASSERT(boot_fleet_roster_check(&db, late, FRS_NOW + 1000) !=
               BOOT_FLEET_ROSTER_MEMBER);
        /* The very next rebuild reaches it. */
        boot_fleet_roster_counts(&c0);
        ASSERT_EQ(frs_check(&db, 7), BOOT_FLEET_ROSTER_MEMBER);
        boot_fleet_roster_counts(&c1);
        ASSERT(c1.verifies - c0.verifies <= BOOT_FLEET_ROSTER_SCAN_ROWS);
        PASS();
    } _test_next:;
    zcl_fleet_roster_provider_install(NULL);
    boot_fleet_roster_test_reset();
    if (open)
        node_db_close(&db);
    return failures;
}

/* A row the walk met that no longer reads back may be the very row that names
 * a member: the scan is unverifiable and keeps what it held. */
static int test_fleet_roster_scan_unreadable(void)
{
    int failures = 0;
    struct node_db db;
    bool open = false;
    memset(&db, 0, sizeof db);
    TEST("fleet roster scan: a pending row that no longer reads back makes "
         "the roster unverifiable and leaves the proven lines as they were") {
        struct boot_fleet_roster_counts c0, c1;
        ASSERT(node_db_open(&db, ":memory:"));
        open = true;
        frs_install();
        ASSERT(frs_store(&db, 1, "G1"));
        ASSERT_EQ(frs_check(&db, 1), BOOT_FLEET_ROSTER_MEMBER);
        ASSERT(frs_store(&db, 2, "G2"));
        ASSERT(node_db_exec(&db, "UPDATE fleet_board_posts SET text='G9' "
                                 "WHERE text='G2'"));
        ASSERT_EQ(frs_check(&db, 1), BOOT_FLEET_ROSTER_UNVERIFIABLE);
        ASSERT_EQ(frs_check(&db, 9), BOOT_FLEET_ROSTER_UNVERIFIABLE);
        /* The row goes: the first line is still proven, with no new verify. */
        ASSERT(node_db_exec(&db, "DELETE FROM fleet_board_posts WHERE "
                                 "text='G9'"));
        boot_fleet_roster_counts(&c0);
        ASSERT_EQ(frs_check(&db, 1), BOOT_FLEET_ROSTER_MEMBER);
        boot_fleet_roster_counts(&c1);
        ASSERT_EQ(c1.verifies, c0.verifies);
        PASS();
    } _test_next:;
    zcl_fleet_roster_provider_install(NULL);
    boot_fleet_roster_test_reset();
    if (open)
        node_db_close(&db);
    return failures;
}

/* A peer that resends a refused post must cost one log line per window. */
static int test_fleet_ingest_drop_log_window(void)
{
    int failures = 0;
    TEST("fleet board: 50 locally refused posts in one window log one line, "
         "the next window reports the 49 left out") {
        boot_fleet_roster_test_reset();
        const int64_t t0 = 1000000;
        uint64_t skipped = 99;
        int lines = 0;
        for (int i = 0; i < 50; i++)
            if (boot_fleet_roster_log_due(BOOT_FLEET_ROSTER_LOG_INGEST_DROPPED,
                                          t0 + i % 10, &skipped))
                lines++;
        ASSERT_EQ(lines, 1);
        ASSERT_EQ(skipped, (uint64_t)0);
        ASSERT(boot_fleet_roster_log_due(BOOT_FLEET_ROSTER_LOG_INGEST_DROPPED,
                                         t0 + BOOT_FLEET_ROSTER_LOG_WINDOW_S,
                                         &skipped));
        ASSERT_EQ(skipped, (uint64_t)49);
        /* The roster-drop kind has its own budget. */
        ASSERT(boot_fleet_roster_log_due(BOOT_FLEET_ROSTER_LOG_POST_DROPPED,
                                         t0, &skipped));
        PASS();
    } _test_next:;
    boot_fleet_roster_test_reset();
    return failures;
}

struct frs_head_fixture {
    char state[PATH_MAX];
    char *previous_state;
    bool isolated;
    uint8_t seed[FLEET_ENROL_SEED_BYTES];
    uint8_t op[FLEET_ENROL_PUBKEY_BYTES];
    char line[FLEET_ENROL_HEAD_TEXT_MAX];
};

#ifdef _WIN32
#define FRS_STATE_ENV "ZCL_STATE_ROOT"
#else
#define FRS_STATE_ENV "XDG_STATE_HOME"
#endif

static bool frs_head_isolate(struct frs_head_fixture *fixture, const char *tag)
{
    const char *previous = getenv(FRS_STATE_ENV);
    bool present = false;
    fixture->previous_state = previous ? strdup(previous) : NULL;
    if (previous && !fixture->previous_state)
        return false;
    test_make_tmpdir(fixture->state, sizeof(fixture->state), "fleet_roster", tag);
    fixture->isolated = setenv(FRS_STATE_ENV, fixture->state, 1) == 0;
    return fixture->isolated &&
           fleet_enrol_key_load(fixture->seed, fixture->op, true, &present,
                                NULL) && present;
}

static void frs_head_restore(struct frs_head_fixture *fixture)
{
    if (fixture->isolated) {
        if (fixture->previous_state)
            (void)setenv(FRS_STATE_ENV, fixture->previous_state, 1);
        else
            (void)unsetenv(FRS_STATE_ENV);
    }
    free(fixture->previous_state);
    if (fixture->state[0])
        (void)test_rm_rf_recursive(fixture->state);
}

static bool frs_head_mint(struct frs_head_fixture *fixture, uint64_t seq,
                         const uint8_t *keys, size_t count)
{
    return fleet_head_mint(seq, FRS_NOW, keys, count, fixture->seed, fixture->op,
                           fixture->line, sizeof(fixture->line), NULL);
}

static int test_fleet_roster_revocation_dominates(void)
{
    int failures = 0;
    struct frs_head_fixture fixture = {0};
    TEST("fleet roster head: stale and concurrent heads cannot replace a "
         "revocation, and merging new keys carries it forward") {
        struct fleet_head head;
        uint8_t revoked[32], keys[FLEET_ENROL_HEAD_REVOKED_MAX][32] = {{1}};
        uint8_t dropped[FLEET_ENROL_HEAD_REVOKED_MAX][32];
        size_t count = 1, n_dropped = 0;
        bool replaced = false;
        frs_key(2, revoked);
        ASSERT(frs_head_isolate(&fixture, "dominance"));
        ASSERT(frs_head_mint(&fixture, 2, revoked, 1));
        ASSERT(fleet_head_import(fixture.line, fixture.op, false, &head,
                                 &replaced, NULL));
        for (uint64_t seq = 1; seq <= 2; seq++) {
            ASSERT(frs_head_mint(&fixture, seq, NULL, 0));
            ASSERT(!fleet_head_import(fixture.line, fixture.op, false, &head,
                                      &replaced, NULL));
            ASSERT(!replaced);
        }
        ASSERT_EQ(fleet_roster_head_merge_held(fixture.op, NULL, keys, &count,
                                              dropped, &n_dropped, NULL),
                  FLEET_HEAD_MERGE_OK);
        ASSERT_EQ(count, 2u);
        ASSERT_EQ(n_dropped, 0u);
        ASSERT(memcmp(keys[1], revoked, sizeof(revoked)) == 0);
        ASSERT(frs_head_mint(&fixture, 3, &keys[0][0], count));
        ASSERT(fleet_head_import(fixture.line, fixture.op, false, &head,
                                 &replaced, NULL));
        ASSERT(fleet_head_revokes(&head, revoked));
        PASS();
    } _test_next:;
    frs_head_restore(&fixture);
    return failures;
}

static int test_fleet_roster_head_failure_atomic(void)
{
    int failures = 0;
    struct frs_head_fixture fixture = {0};
    TEST("fleet roster head: truncated offers, failed writes and failed "
         "merges preserve the held roster and merge outputs") {
        struct fleet_head head;
        char stage[PATH_MAX];
        uint8_t revoked[2][32] = {{2}, {3}};
        uint8_t keys[FLEET_ENROL_HEAD_REVOKED_MAX][32] = {0};
        uint8_t dropped[FLEET_ENROL_HEAD_REVOKED_MAX][32] = {{4}};
        char drop_csv[FLEET_ENROL_PUBKEY_HEX + 1u];
        size_t count = FLEET_ENROL_HEAD_REVOKED_MAX - 1u, n_dropped = 1;
        bool replaced = false;
        ASSERT(frs_head_isolate(&fixture, "atomic"));
        ASSERT(frs_head_mint(&fixture, 1, &revoked[0][0], 2));
        ASSERT(fleet_head_import(fixture.line, fixture.op, false, &head,
                                 &replaced, NULL));
        ASSERT(frs_head_mint(&fixture, 2, &revoked[0][0], 2));
        fixture.line[strlen(fixture.line) / 2u] = '\0';
        ASSERT(!fleet_head_import(fixture.line, fixture.op, false, &head,
                                  &replaced, NULL));
        ASSERT(!replaced);
        ASSERT(fleet_enrol_state_path("roster.head.seq.stage", stage,
                                     sizeof(stage)));
        ASSERT_EQ(mkdir(stage, 0700), 0);
        ASSERT(frs_head_mint(&fixture, 2, &revoked[0][0], 2));
        ASSERT(!fleet_head_import(fixture.line, fixture.op, false, &head,
                                  &replaced, NULL));
        ASSERT(!replaced);
        ASSERT_EQ(fleet_head_load(fixture.op, &head, NULL), FLEET_HEAD_OK);
        ASSERT_EQ(head.seq, 1u);
        ASSERT(fleet_head_revokes(&head, revoked[0]));
        ASSERT(fleet_head_revokes(&head, revoked[1]));
        zcl_hex_encode(revoked[0], sizeof(revoked[0]), drop_csv);
        drop_csv[FLEET_ENROL_PUBKEY_HEX - 1u] = ',';
        drop_csv[FLEET_ENROL_PUBKEY_HEX] = '\0';
        ASSERT_EQ(fleet_roster_head_merge_held(fixture.op, drop_csv, keys,
                                              &count, dropped, &n_dropped,
                                              NULL),
                  FLEET_HEAD_MERGE_DROP_INVALID);
        ASSERT_EQ(fleet_roster_head_merge_held(fixture.op, NULL, keys, &count,
                                              dropped, &n_dropped, NULL),
                  FLEET_HEAD_MERGE_TOO_LARGE);
        ASSERT_EQ(count, FLEET_ENROL_HEAD_REVOKED_MAX - 1u);
        ASSERT_EQ(keys[count][0], 0u);
        ASSERT_EQ(n_dropped, 1u);
        ASSERT_EQ(dropped[0][0], 4u);
        PASS();
    } _test_next:;
    frs_head_restore(&fixture);
    return failures;
}

static bool frs_append_machine(const struct frs_head_fixture *fixture,
                               uint8_t box[32])
{
    uint8_t secret[32];
    uint8_t invite_wire[FLEET_ENROL_INVITE_WIRE_MAX];
    uint8_t receipt_wire[FLEET_ENROL_RECEIPT_WIRE_MAX];
    size_t invite_len = 0, receipt_len = 0;
    char text[FLEET_ENROL_MACHINE_TEXT_MAX];
    struct fleet_invite invite;
    struct fleet_receipt receipt;
    const struct fleet_box_facts facts = {.hostname = "budget-box"};
    frs_signing_key(7, box, secret);
    return fleet_invite_mint("budget-box", 1, "", fixture->seed, fixture->op,
                             FRS_NOW, text, sizeof(text), &invite, NULL) &&
           fleet_invite_parse(text, &invite, invite_wire, sizeof(invite_wire),
                              &invite_len, NULL) &&
           fleet_receipt_mint(invite_wire, invite_len, "", &facts, "", secret,
                              box, NULL, text, sizeof(text), NULL) &&
           fleet_receipt_parse(text, &receipt, receipt_wire,
                               sizeof(receipt_wire), &receipt_len, NULL) &&
           fleet_machine_mint(receipt_wire, receipt_len, FRS_NOW,
                              FLEET_ENROL_PORT_FIRST, fixture->seed,
                              fixture->op, text, sizeof(text), NULL) &&
           fleet_roster_append(text, NULL);
}

static int test_fleet_roster_revoke_budget(void)
{
    int failures = 0;
    struct frs_head_fixture fixture = {0};
    struct zcl_command_reply reply;
    struct json_value input;
    zcl_command_reply_init(&reply, "zcl.fleet.roster.revoke.v1");
    json_init(&input);
    json_set_object(&input);
    TEST("fleet roster revoke: a tiny response budget preserves the held head") {
        struct fleet_head head;
        uint8_t box[32], revoked[32] = {2};
        char hex[FLEET_ENROL_PUBKEY_HEX];
        bool replaced = false;
        struct zcl_command_request request = {
            .input = &input,
            .success_data_budget_provided = true,
            .success_data_budget = 1,
        };
        ASSERT(frs_head_isolate(&fixture, "revoke-budget"));
        ASSERT(frs_append_machine(&fixture, box));
        ASSERT(frs_head_mint(&fixture, 1, revoked, 1));
        ASSERT(fleet_head_import(fixture.line, fixture.op, false, &head,
                                 &replaced, NULL));
        zcl_hex_encode(box, sizeof(box), hex);
        ASSERT(json_push_kv_str(&input, "box_pubkey", hex));
        ASSERT(json_push_kv_str(&input, "confirm_revoke", "yes"));
        zcl_native_handle_fleet_roster_revoke(&request, &reply);
        ASSERT_EQ(reply.status, ZCL_COMMAND_STATUS_FAILED);
        ASSERT_STR_EQ(reply.error.code, "RESPONSE_BUDGET_EXCEEDED");
        ASSERT(!reply.error.mutated);
        ASSERT_EQ(reply.next_count, 0u);
        ASSERT_EQ(fleet_head_load(fixture.op, &head, NULL), FLEET_HEAD_OK);
        ASSERT_EQ(head.seq, 1u);
        ASSERT_EQ(head.n_revoked, 1u);
        ASSERT(fleet_head_revokes(&head, revoked));
        PASS();
    } _test_next:;
    json_free(&input);
    zcl_command_reply_free(&reply);
    frs_head_restore(&fixture);
    return failures;
}

int test_fleet_roster_scan(void)
{
    int failures = 0;
    failures += test_fleet_roster_scan_offset();
    failures += test_fleet_roster_scan_unreadable();
    failures += test_fleet_ingest_drop_log_window();
    failures += test_fleet_roster_revocation_dominates();
    failures += test_fleet_roster_head_failure_atomic();
    failures += test_fleet_roster_revoke_budget();
    return failures;
}
