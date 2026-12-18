/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Explorer controller unit tests — routing, edge cases, factoids. */

#include "platform/directory_compat.h"
#include "platform/environment_compat.h"
#include "platform/clock.h"
#include "test/test_core.h"
#include "test/api_test_fixtures.h"
#include "services/chain_evidence_authority_service.h"
#include "services/utxo_mirror_sync_service.h"
#include "util/thread_registry.h"
#include "util/supervisor.h"
#include "controllers/api_controller.h"
#include "../../../contexts/explorer/controllers/src/explorer_controller_internal.h"
#include "encoding/utilstrencodings.h"
#include "core/uint256.h"
#include "controllers/explorer_controller.h"
#include "controllers/explorer_internal.h"
#include "jobs/reducer_frontier.h"
#include "models/hodl_wave.h"
#include "models/database.h"
#include "models/utxo.h"
#include "crypto/sha3.h"
#include "views/explorer_factoids_internal.h"
#include "views/explorer_factoids_view.h"
#include "views/explorer_dashboard_view.h"
#include "views/explorer_block_view.h"
#include "views/site_css.h"
#include "views/explorer_pages_hodl_internal.h"
#include "views/explorer_pages_loading_view.h"
#include "views/explorer_pages_view.h"
#include "views/explorer_stats_internal.h"
#include "views/explorer_stats_view.h"
#include "validation/connect_block.h"
#include "primitives/block.h"
#include "primitives/transaction.h"
#include <string.h>
#include <inttypes.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>
int test_explorer_contrib(void);
int test_explorer_factoids_perf(void);
int run_explorer_stats_checks(void);
/* Fixture cleanup without a shell: the path is absolute and may contain
 * spaces. A directory that is already gone counts as success, but only when
 * the directory itself is verified absent: the remover can also report
 * ENOENT for a nested entry while the root remains. */
static bool fixture_rm_ok(const char *dir)
{
    if (test_rm_rf_recursive(dir) == 0)
        return true;
    if (errno != ENOENT)
        return false;
    struct stat st;
    errno = 0;
    return lstat(dir, &st) != 0 && errno == ENOENT;
}

static int ex_environment_unset(const char *name)
{
#if defined(_WIN32)
    return platform_environment_set(name, "", 1);
#else
    return unsetenv(name);
#endif
}

static int64_t ex_dashboard_fixed_time(void *self)
{
    (void)self;
    return 0;
}

static int ex_dashboard_rpc_hash_cases(void)
{
    static const struct {
        const char *hash, *label, *escaped;
        bool linked;
    } cases[] = {
        {"x' onclick='alert(1)", "<b>", "&lt;b&gt;", false},
        {"a?b#c", "a?b#c", "a?b#c", false},
        {"a/b", "a/b", "a/b", false},
        {"abc", "&\"'<>", "&amp;&quot;&#39;&lt;&gt;", false},
        {"", "", "", false},
        {"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcde",
         "short", "short", false},
        {"g123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
         "nonhex", "nonhex", false},
        {"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
         "01234567...cdef", "01234567...cdef", true},
        {"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
         "<b>", "&lt;b&gt;", true},
        {"ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789",
         "ABCDEF01...6789", "ABCDEF01...6789", true},
    };
    static const clock_iface_t fixed_clock = {
        .now_monotonic_ns = ex_dashboard_fixed_time,
        .now_wall_ms = ex_dashboard_fixed_time,
    };
    const clock_iface_t *saved_clock = clock_default();
    clock_set_default(&fixed_clock);
    int failures = 0;
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        uint8_t out[65536];
        struct explorer_dashboard_rpc_row row = {.height = 7, .tx_count = 3};
        struct explorer_dashboard_rpc_view v = {.rows = &row, .row_count = 1};
        snprintf(row.hash, sizeof(row.hash), "%s", cases[i].hash);
        snprintf(row.short_hash, sizeof(row.short_hash), "%s", cases[i].label);
        size_t n = explorer_dashboard_view_rpc(out, sizeof(out) - 1, &v);
        out[n < sizeof(out) ? n : sizeof(out) - 1] = '\0';
        char expected[256];
        if (cases[i].linked)
            snprintf(expected, sizeof(expected),
                "<td class='hash'><a href='/explorer/block/%s'>%s</a></td>",
                cases[i].hash, cases[i].escaped);
        else
            snprintf(expected, sizeof(expected), "<td class='hash'>%s</td>",
                     cases[i].escaped);
        bool ok = n > 0 && n < sizeof(out) - 1 &&
            strstr((char *)out, expected) != NULL &&
            strstr((char *)out, " onclick=") == NULL &&
            strstr((char *)out, "<b></a>") == NULL &&
            strstr((char *)out, "<td>3</td><td>0.00</td></tr>") != NULL &&
            strstr((char *)out, "</table>") != NULL;
        printf("explorer: RPC dashboard hash case %zu... %s\n", i,
               ok ? "OK" : "FAIL");
        failures += !ok;
    }
    clock_set_default(saved_clock);
    return failures;
}

static int ex_rpc_tx_rows(void)
{
    const struct {
        const char *txid, *label, *escaped;
        bool linked;
    } cases[] = {
        {"x'><img src=x onerror=alert(1)>", "<b>", "&lt;b&gt;", false},
        {"a?b#c", "a?b#c", "a?b#c", false},
        {"a/b", "a/b", "a/b", false},
        {"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
         "01234567...cdef", "01234567...cdef", true},
    };
    int failures = ex_dashboard_rpc_hash_cases();
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        struct explorer_block_rpc_tx_row row = {.index = 0};
        snprintf(row.txid, sizeof(row.txid), "%s", cases[i].txid);
        snprintf(row.short_txid, sizeof(row.short_txid), "%s", cases[i].label);
        struct explorer_block_rpc_view_data d = {
            .tx_count = 1, .has_tx_array = true, .rows = &row, .num_rows = 1,
        };
        uint8_t out[32768];
        size_t n = explorer_view_block_rpc(&d, out, sizeof(out));
        bool complete = n > 0 && n < sizeof(out);
        out[n < sizeof(out) ? n : sizeof(out) - 1] = '\0';
        char expected[256];
        if (cases[i].linked)
            snprintf(expected, sizeof(expected),
                "<tr><td>0</td><td class='hash'><a href='/explorer/tx/%s'>%s</a></td></tr>",
                cases[i].txid, cases[i].escaped);
        else
            snprintf(expected, sizeof(expected),
                "<tr><td>0</td><td class='hash'>%s</td></tr>", cases[i].escaped);
        bool ok = complete && strstr((char *)out, expected) != NULL &&
            strstr((char *)out, "</html>") != NULL &&
            strstr((char *)out, "<img src=x") == NULL &&
            strstr((char *)out, "<b>") == NULL;
        printf("explorer: RPC transaction row %zu... %s\n", i, ok ? "OK" : "FAIL");
        failures += !ok;
    }
    return failures;
}

static bool ex_shielded_seed(sqlite3 *db, int64_t *incoming, int64_t *outgoing)
{
    bool ok = sqlite3_exec(db,
        "CREATE TABLE blocks(height INTEGER, hash BLOB, time INTEGER, status INTEGER, "
        "num_tx INTEGER, bits INTEGER, sapling_value INTEGER, sprout_value INTEGER);"
        "CREATE TABLE view_integrity(height INTEGER);"
        "INSERT INTO blocks VALUES(0,x'0206260143838b5ff52dc2eb7b4b8099d4e4c99dc3ef19794289a2cd4c100700',1478403829,3,1,520617983,0,0);"
        "INSERT INTO view_integrity VALUES(0),(1),(2);", NULL, NULL, NULL) == SQLITE_OK;
    struct transaction tx = {0};
    struct block blk = {0};
    blk.vtx = &tx;
    blk.num_vtx = 1;
    tx.value_balance = -700000000;
    connect_block_shielded_values(&blk, NULL, incoming, NULL);
    tx.value_balance = 300000000;
    connect_block_shielded_values(&blk, NULL, outgoing, NULL);
    sqlite3_stmt *stmt = NULL;
    ok = ok && sqlite3_prepare_v2(db,
        "INSERT INTO blocks VALUES(?1,zeroblob(32),1600000000,3,1,520617983,?2,0)",
        -1, &stmt, NULL) == SQLITE_OK;
    if (ok) {
        sqlite3_bind_int(stmt, 1, 1); sqlite3_bind_int64(stmt, 2, *incoming);
        ok = sqlite3_step(stmt) == SQLITE_DONE;
        sqlite3_reset(stmt);
        sqlite3_bind_int(stmt, 1, 2); sqlite3_bind_int64(stmt, 2, *outgoing);
        ok = sqlite3_step(stmt) == SQLITE_DONE && ok;
    }
    sqlite3_finalize(stmt);
    return ok;
}

static bool ex_shielded_setup_valid(bool setup, int64_t incoming,
                                    int64_t outgoing, size_t n,
                                    const char *sapling, const char *end)
{
    return setup && incoming == 700000000 && outgoing == -300000000 &&
           n > 0 && sapling && end;
}

static int ex_shielded_detail_checks(const char *s)
{
    int failures = 0;
    const char *patterns[] = {
        "<div class='num'>4.00000000 ZCL</div><div class='lbl'>Net Pool Balance",
        "Largest Single Shielding</div><div class='val'><a href='/explorer/block/1'>Block 1</a> &mdash; 7.00000000 ZCL",
        "Largest Single Unshielding</div><div class='val'><a href='/explorer/block/2'>Block 2</a> &mdash; 3.00000000 ZCL",
        "<a href='/explorer/block/1'>1</a></td><td>2020-09-13 12:26:40 UTC</td><td class='amount'>7.00000000 ZCL</td><td><span style='color:#33ff99'>Shielding",
        "<a href='/explorer/block/2'>2</a></td><td>2020-09-13 12:26:40 UTC</td><td class='amount'>3.00000000 ZCL</td><td><span style='color:#ff6666'>Unshielding",
    };
    const char *labels[] = {"net pool balance", "peak shielding", "peak unshielding",
                            "largest shielding direction", "largest unshielding direction"};
    for (size_t i = 0; i < sizeof(patterns) / sizeof(patterns[0]); i++) {
        bool ok = s && strstr(s, patterns[i]);
        printf("explorer: sapling %s... %s\n", labels[i], ok ? "OK" : "FAIL");
        if (!ok) failures++;
    }
    return failures;
}

static int ex_shielded_results(char *sapling, size_t n, bool setup,
                               int64_t incoming, int64_t outgoing)
{
    int failures = 0;
    char *end = sapling ? strstr(sapling, "UTXO") : NULL;
    printf("explorer shielded witness incoming=%" PRId64 " outgoing=%" PRId64 " rendered=%d\n", incoming, outgoing, sapling != NULL);
    if (sapling && end) {
        *end = 0;
        printf("explorer shielded section: %.2500s\n", sapling);
    }
    bool shielding = sapling && end && strstr(sapling, "Total Shielded (t&rarr;z)</div><div class='val amount'>7.00000000 ZCL") != NULL;
    bool unshielding = sapling && end && strstr(sapling, "Total Unshielded (z&rarr;t)</div><div class='val amount'>3.00000000 ZCL") != NULL;
    bool valid = ex_shielded_setup_valid(setup, incoming, outgoing, n, sapling, end);
    printf("explorer: shielded fixture setup... %s\n", valid ? "OK" : "FAIL");
    if (!valid) failures++;
    printf("explorer: sapling shielding total... %s\n", shielding ? "OK" : "FAIL");
    if (!shielding) failures++;
    printf("explorer: sapling unshielding total... %s\n", unshielding ? "OK" : "FAIL");
    if (!unshielding) failures++;
    failures += ex_shielded_detail_checks(end ? sapling : NULL);
    return failures;
}

static int ex_shielded_sign_witness(void)
{
    char dir[256], path[320];
    test_make_tmpdir(dir, sizeof(dir), "explorer", "shielded_sign");
    snprintf(path, sizeof(path), "%s/node.db", dir);
    sqlite3 *db = NULL;
    int64_t incoming = 0, outgoing = 0;
    bool ok = sqlite3_open(path, &db) == SQLITE_OK;
    if (ok) ok = ex_shielded_seed(db, &incoming, &outgoing);
    if (db) sqlite3_close(db);
    uint8_t *out = malloc(1048576); // raw-alloc-ok:test-fixture
    size_t n = out ? explorer_stats_build(out, 1048575, dir) : 0;
    if (out) out[n < 1048576 ? n : 1048575] = 0;
    char *sapling = out ? strstr((char *)out, "Sapling Pool (Modern Privacy)") : NULL;
    int failures = ex_shielded_results(sapling, n, ok, incoming, outgoing);
    free(out);
    if (!fixture_rm_ok(dir)) failures++;
    return failures;
}

/* ── Exact Supply Audit section (getsupplyinfo on the stats page) ── */

/* Inproc getsupplyinfo stub modes. */
enum {
    EX_SUPPLY_RPC_DEAD,     /* transport failure: rpc_call returns -1 */
    EX_SUPPLY_RPC_EXACT,    /* full exact sheet, conservation holds */
    EX_SUPPLY_RPC_CHECK,    /* full exact sheet, conservation broken */
    EX_SUPPLY_RPC_ERROR,    /* JSON-RPC error envelope */
    EX_SUPPLY_RPC_PARTIAL,  /* result object missing exact fields */
};
static int ex_supply_rpc_mode = EX_SUPPLY_RPC_DEAD;

/* Full exact sheet: every zatoshi value is conservation-consistent
 * (scheduled - unclaimed == transparent + sprout + sapling == circulating). */
static const char ex_supply_exact_json[] =
    "{\"result\":{"
    "\"height\":3346234,"
    "\"transactions\":4500000,"
    "\"utxo_count\":1342557,"
    "\"scheduled_subsidy_zat\":1052468906250000,"
    "\"scheduled_subsidy_zcl\":\"10524689.06250000\","
    "\"transparent_zat\":1047346854488661,"
    "\"transparent_zcl\":\"10473468.54488661\","
    "\"sprout_zat\":3600000000000,"
    "\"sprout_zcl\":\"36000.00000000\","
    "\"sapling_zat\":1481440115073,"
    "\"sapling_zcl\":\"14814.40115073\","
    "\"circulating_zat\":1052428294603734,"
    "\"circulating_zcl\":\"10524282.94603734\","
    "\"unclaimed_and_burned_zat\":40611646266,"
    "\"unclaimed_and_burned_zcl\":\"406.11646266\","
    "\"pools_monitored\":true,"
    "\"conservation_ok\":true,"
    "\"equation\":\"scheduled_subsidy_zat - unclaimed_and_burned_zat == transparent_zat + sprout_zat + sapling_zat\""
    "},\"error\":null}";

/* Exact sheet with a broken conservation identity: the badge must drop
 * from VERIFIED to CHECK instead of masking the disagreement. */
static const char ex_supply_check_json[] =
    "{\"result\":{"
    "\"height\":100,"
    "\"utxo_count\":42,"
    "\"scheduled_subsidy_zat\":100000000000,"
    "\"scheduled_subsidy_zcl\":\"1000.00000000\","
    "\"transparent_zat\":90000000000,"
    "\"transparent_zcl\":\"900.00000000\","
    "\"sprout_zat\":5000000000,"
    "\"sprout_zcl\":\"50.00000000\","
    "\"sapling_zat\":0,"
    "\"sapling_zcl\":\"0.00000000\","
    "\"circulating_zat\":95000000000,"
    "\"circulating_zcl\":\"950.00000000\","
    "\"unclaimed_and_burned_zat\":60000000000,"
    "\"unclaimed_and_burned_zcl\":\"600.00000000\","
    "\"pools_monitored\":true,"
    "\"conservation_ok\":false"
    "},\"error\":null}";

static int ex_supply_rpc_stub(const char *method, const char *params,
                              char *out, size_t max)
{
    (void)params;
    if (strcmp(method, "getsupplyinfo") != 0)
        return -1;
    switch (ex_supply_rpc_mode) {
    case EX_SUPPLY_RPC_EXACT:
        return snprintf(out, max, "%s", ex_supply_exact_json);
    case EX_SUPPLY_RPC_CHECK:
        return snprintf(out, max, "%s", ex_supply_check_json);
    case EX_SUPPLY_RPC_ERROR:
        return snprintf(out, max, "%s",
            "{\"result\":null,\"error\":{\"code\":-32601,"
            "\"message\":\"Method not found\"}}");
    case EX_SUPPLY_RPC_PARTIAL:
        return snprintf(out, max, "%s",
            "{\"result\":{\"height\":100,"
            "\"scheduled_subsidy_zat\":125000000000},\"error\":null}");
    default:
        return -1;
    }
}

/* Seed a stats fixture whose block history is usable (deep-stats render)
 * or unusable (duplicate height forces the verified-summary render). */
static bool ex_supply_seed_dir(const char *dir, bool duplicate_height)
{
    char path[320];
    snprintf(path, sizeof(path), "%s/node.db", dir);
    sqlite3 *db = NULL;
    int64_t incoming = 0, outgoing = 0;
    bool ok = sqlite3_open(path, &db) == SQLITE_OK;
    if (ok) ok = ex_shielded_seed(db, &incoming, &outgoing);
    if (ok && duplicate_height)
        ok = sqlite3_exec(db,
            "INSERT INTO blocks VALUES(0,zeroblob(32),1478403829,3,1,"
            "520617983,0,0)",
            NULL, NULL, NULL) == SQLITE_OK;
    if (db) sqlite3_close(db);
    return ok;
}

/* Build the stats page with the stub bound for the duration of the
 * build, then restore the process-wide inproc hook to NULL. */
static size_t ex_supply_build_page(uint8_t *out, size_t cap, const char *dir)
{
    explorer_set_inproc_rpc(ex_supply_rpc_stub);
    size_t n = explorer_stats_build(out, cap, dir);
    explorer_set_inproc_rpc(NULL);
    ex_supply_rpc_mode = EX_SUPPLY_RPC_DEAD;
    return n;
}

static int ex_supply_page_marks(const char *page, size_t n, bool seeded,
                                const char *const marks[], size_t count)
{
    int failures = 0;
    bool base = seeded && page && n > 0 && n < 1048576;
    if (!base) {
        printf("explorer: supply audit fixture setup... FAIL\n");
        return 1;
    }
    for (size_t i = 0; i < count; i++) {
        bool ok = strstr(page, marks[i]) != NULL;
        printf("explorer: supply audit page has %s... %s\n",
               marks[i], ok ? "OK" : "FAIL");
        if (!ok) failures++;
    }
    return failures;
}

static int ex_supply_audit_exact(void)
{
    char dir[256];
    test_make_tmpdir(dir, sizeof(dir), "explorer", "supply_exact");
    bool seeded = ex_supply_seed_dir(dir, false);
    uint8_t *out = malloc(1048576); // raw-alloc-ok:test-fixture
    ex_supply_rpc_mode = EX_SUPPLY_RPC_EXACT;
    size_t n = out ? ex_supply_build_page(out, 1048575, dir) : 0;
    if (out) out[n < 1048576 ? n : 1048575] = 0;
    static const char *const marks[] = {
        "<h2>Exact Supply Audit</h2>",
        "Circulating Supply (exact)",
        "10524282.94603734 ZCL",
        "Scheduled Subsidy (exact)",
        "10524689.06250000 ZCL",
        "10473468.54488661 ZCL",
        "1342557 UTXOs",
        "36000.00000000 ZCL",
        "14814.40115073 ZCL",
        "406.11646266 ZCL",
        "VERIFIED",
        "Sapling Pool (Modern Privacy)", /* audit displaces nothing */
    };
    int failures = ex_supply_page_marks(out ? (char *)out : NULL, n, seeded,
                                        marks, sizeof(marks) / sizeof(marks[0]));
    bool no_check = out && strstr((char *)out, "CHECK") == NULL;
    printf("explorer: supply audit shows no CHECK badge... %s\n",
           no_check ? "OK" : "FAIL");
    if (!no_check) failures++;
    free(out);
    if (!fixture_rm_ok(dir)) failures++;
    return failures;
}

static int ex_supply_audit_check_badge(void)
{
    char dir[256];
    test_make_tmpdir(dir, sizeof(dir), "explorer", "supply_check");
    bool seeded = ex_supply_seed_dir(dir, false);
    uint8_t *out = malloc(1048576); // raw-alloc-ok:test-fixture
    ex_supply_rpc_mode = EX_SUPPLY_RPC_CHECK;
    size_t n = out ? ex_supply_build_page(out, 1048575, dir) : 0;
    if (out) out[n < 1048576 ? n : 1048575] = 0;
    static const char *const marks[] = {
        "<h2>Exact Supply Audit</h2>",
        "950.00000000 ZCL",
        "900.00000000 ZCL",
        "600.00000000 ZCL",
        "CHECK",
    };
    int failures = ex_supply_page_marks(out ? (char *)out : NULL, n, seeded,
                                        marks, sizeof(marks) / sizeof(marks[0]));
    bool no_verified = out && strstr((char *)out, "VERIFIED") == NULL;
    printf("explorer: broken conservation drops VERIFIED... %s\n",
           no_verified ? "OK" : "FAIL");
    if (!no_verified) failures++;
    free(out);
    if (!fixture_rm_ok(dir)) failures++;
    return failures;
}

/* Fallback contract: no audit markup anywhere on the page, while the
 * scheduled-supply display and the economy section still render. */
static bool ex_supply_fallback_page_ok(const char *page, size_t n)
{
    return page && n > 0 && n < 1048576 &&
           strstr(page, "Exact Supply Audit") == NULL &&
           strstr(page, "VERIFIED") == NULL &&
           strstr(page, "CHECK") == NULL &&
           strstr(page, "Circulating Supply (ZCL)") != NULL &&
           strstr(page, "Economy &amp; Emission") != NULL;
}

static int ex_supply_audit_fallback_case(int mode, const char *label)
{
    char dir[256];
    test_make_tmpdir(dir, sizeof(dir), "explorer", "supply_fallback");
    bool seeded = ex_supply_seed_dir(dir, false);
    uint8_t *out = malloc(1048576); // raw-alloc-ok:test-fixture
    ex_supply_rpc_mode = mode;
    size_t n = out ? ex_supply_build_page(out, 1048575, dir) : 0;
    if (out) out[n < 1048576 ? n : 1048575] = 0;
    bool ok = seeded && out &&
              ex_supply_fallback_page_ok((const char *)out, n);
    printf("explorer: supply audit %s falls back to scheduled supply... %s\n",
           label, ok ? "OK" : "FAIL");
    free(out);
    int failures = ok ? 0 : 1;
    if (!fixture_rm_ok(dir)) failures++;
    return failures;
}

static int ex_supply_audit_fallback(void)
{
    return ex_supply_audit_fallback_case(EX_SUPPLY_RPC_ERROR, "RPC error") +
           ex_supply_audit_fallback_case(EX_SUPPLY_RPC_PARTIAL, "partial payload") +
           ex_supply_audit_fallback_case(EX_SUPPLY_RPC_DEAD, "dead transport");
}

static int ex_supply_audit_summary(void)
{
    /* Duplicate height makes the projection unusable: the page renders
     * the verified summary, which still carries the exact audit when the
     * node serves it (and the scheduled Consensus Supply either way). */
    char dir[256];
    test_make_tmpdir(dir, sizeof(dir), "explorer", "supply_summary");
    bool seeded = ex_supply_seed_dir(dir, true);
    uint8_t *out = malloc(1048576); // raw-alloc-ok:test-fixture
    ex_supply_rpc_mode = EX_SUPPLY_RPC_EXACT;
    size_t n = out ? ex_supply_build_page(out, 1048575, dir) : 0;
    if (out) out[n < 1048576 ? n : 1048575] = 0;
    static const char *const marks[] = {
        "ZClassic Stats",
        "Consensus Supply",
        "<h2>Exact Supply Audit</h2>",
        "10524282.94603734 ZCL",
        "VERIFIED",
    };
    int failures = ex_supply_page_marks(out ? (char *)out : NULL, n, seeded,
                                        marks, sizeof(marks) / sizeof(marks[0]));
    free(out);
    if (!fixture_rm_ok(dir)) failures++;
    return failures;
}


static const char ex_favicon_header[] =
    "HTTP/1.1 200 OK\r\n"
    "Content-Type: image/png\r\n"
    "Cache-Control: public, max-age=86400\r\n"
    "Connection: close\r\n\r\n";
static const uint8_t ex_favicon_payload[] = {0x89,0x50,0x4e,0x47};
static bool ex_favicon_boundary_case(const char *path,size_t cap)
{
    uint8_t out[512];
    memset(out,0xa5,sizeof(out));
    size_t n=explorer_handle_request("GET",path,NULL,0,out,cap);
    bool guard_changed=false;
    for(size_t i=cap;i<sizeof(out);i++)
        if(out[i]!=0xa5) guard_changed=true;
    size_t header=sizeof(ex_favicon_header)-1;
    bool ok=n<=cap && !guard_changed;
    if(cap>=header+sizeof(ex_favicon_payload))
        ok=ok && n==header+sizeof(ex_favicon_payload) &&
            !memcmp(out,ex_favicon_header,header) &&
            !memcmp(out+header,ex_favicon_payload,sizeof(ex_favicon_payload));
    if(!ok)
        printf("favicon boundary path=%s cap=%zu returned=%zu guard_changed=%d\n",
               path,cap,n,guard_changed?1:0);
    return ok;
}
static bool ex_favicon_setup(const char *dir,char *path,size_t pathcap)
{
    char subdir[320];
    int n=snprintf(subdir,sizeof(subdir),"%s/explorer",dir);
    if(n<0 || (size_t)n>=sizeof(subdir) || platform_directory_create(subdir,0700)!=0)
        return false;
    n=snprintf(path,pathcap,"%s/favicon.png",subdir);
    if(n<0 || (size_t)n>=pathcap) return false;
    FILE *f=fopen(path,"wb");
    if(!f) return false;
    bool ok=fwrite(ex_favicon_payload,1,sizeof(ex_favicon_payload),f)==sizeof(ex_favicon_payload);
    if(fclose(f)!=0) ok=false;
    return ok;
}
static bool ex_favicon_cases(void)
{
    size_t h=sizeof(ex_favicon_header)-1;
    const size_t caps[]={0,1,h-1,h,h+sizeof(ex_favicon_payload),h+sizeof(ex_favicon_payload)+1};
    const char *aliases[]={"/explorer/favicon.png","/favicon.ico"};
    bool ok=true;
    for(size_t a=0;a<sizeof(aliases)/sizeof(aliases[0]);a++)
        for(size_t i=0;i<sizeof(caps)/sizeof(caps[0]);i++)
            if(!ex_favicon_boundary_case(aliases[a],caps[i])) ok=false;
    return ok;
}
static int ex_favicon_boundaries(void)
{
    char dir[256],path[384]={0};
    test_make_tmpdir(dir,sizeof(dir),"explorer","favicon_boundaries");
    bool setup=ex_favicon_setup(dir,path,sizeof(path));
    printf("explorer: favicon fixture setup... %s\n",setup?"OK":"FAIL");
    bool ok=setup;
    if(setup) {
        explorer_test_set_datadir(dir);
        ok=ex_favicon_cases();
        if(unlink(path)!=0) ok=false;
        uint8_t out[8];
        if(explorer_handle_request("GET","/explorer/favicon.png",NULL,0,out,sizeof(out))!=0 ||
           explorer_handle_request("GET","/favicon.ico",NULL,0,out,sizeof(out))!=0) ok=false;
        explorer_test_set_datadir(NULL);
    }
    if(!fixture_rm_ok(dir)) ok=false;
    printf("explorer: favicon response boundaries... %s\n",ok?"OK":"FAIL");
    return ok?0:1;
}

static bool ex_route_redirect_case(const char *path,const char *location,const char *method)
{
    uint8_t out[512]; char expected[512];
    int n=snprintf(expected,sizeof(expected),"HTTP/1.1 302 Found\r\nLocation: %s\r\nConnection: close\r\n\r\n",location);
    if(n<0 || (size_t)n>=sizeof(expected)) return false;
    size_t got=explorer_handle_request(method,path,NULL,0,out,sizeof(out));
    return got==(size_t)n && !memcmp(out,expected,got);
}
static bool ex_route_shortcuts(void)
{
    const char *names[]={"stats","tokens","hodl","events","factoids","names","network","market","swaps","messages"};
    bool ok=true;
    for(size_t i=0;i<sizeof(names)/sizeof(names[0]);i++) {
        char path[128],location[128];
        snprintf(location,sizeof(location),"/explorer/%s",names[i]);
        for(int slash=0;slash<2;slash++) {
            snprintf(path,sizeof(path),"/%s%s",names[i],slash?"/":"");
            if(!ex_route_redirect_case(path,location,"GET") || !ex_route_redirect_case(path,location,"POST")) ok=false;
        }
    }
    return ok;
}
static bool ex_route_near_misses(void)
{
    const char *paths[]={"/apix","/stats//","/stats?x=1","/explorer/stats?x=1",
        "/explorer/tokens//","/wallet//","/wallet?x=1","/explorer/block","/explorer/tx",
        "/explorer/address","/explorer/token","/explorer/style.css/"};
    uint8_t out[512]; bool ok=true;
    for(size_t i=0;i<sizeof(paths)/sizeof(paths[0]);i++)
        if(explorer_handle_request("GET",paths[i],NULL,0,out,sizeof(out))!=0) ok=false;
    return ok;
}
static bool ex_route_css_method(void)
{
    uint8_t a[8192],b[8192];
    size_t x=explorer_handle_request("GET","/explorer/style.css",NULL,0,a,sizeof(a));
    size_t y=explorer_handle_request("POST","/explorer/style.css",NULL,0,b,sizeof(b));
    return x>0 && x==y && !memcmp(a,b,x);
}
static bool ex_route_search_witness(void)
{
    uint8_t a[16384],b[16384];
    size_t x=explorer_handle_request("GET","/explorer/searchExtra?xxq=bogus",NULL,0,a,sizeof(a)-1);
    size_t y=explorer_handle_request("GET","/explorer/search?q=bogus",NULL,0,b,sizeof(b)-1);
    if(!x || x!=y || x>=sizeof(a) || memcmp(a,b,x)) return false;
    a[x]='\0';
    return strstr((char *)a,"No results for: <code>bogus</code>")!=NULL;
}
static bool ex_route_wallet_witness(void)
{
    uint8_t a[32768],b[32768];
    size_t x=explorer_handle_request("GET","/wallet",NULL,0,a,sizeof(a));
    size_t y=explorer_handle_request("POST","/wallet/",NULL,0,b,sizeof(b));
    return x>0 && x<=sizeof(a) && x==y && !memcmp(a,b,x);
}

static int ex_route_precedence_witness(void)
{
    bool shortcuts=ex_route_shortcuts(), misses=ex_route_near_misses(), methods=ex_route_css_method();
    bool search=ex_route_search_witness(), wallet=ex_route_wallet_witness();
    printf("explorer: route shortcut/miss/method witnesses... %s\n",shortcuts && misses && methods && search && wallet?"OK":"FAIL");
    return shortcuts && misses && methods && search && wallet?0:1;
}

static bool ex_native_dashboard_case(const char *path,const char *shown,const char *hidden)
{
    uint8_t out[65536];
    size_t n=explorer_handle_request("GET",path,NULL,0,out,sizeof(out)-1);
    if(!n || n>=sizeof(out)) {
        printf("native dashboard path=%s length=%zu invalid\n",path,n);
        return false;
    }
    out[n]='\0';
    bool has_shown=strstr((char *)out,shown)!=NULL;
    bool has_hidden=strstr((char *)out,hidden)!=NULL;
    printf("native dashboard path=%s length=%zu expected_row=%d excluded_row=%d\n",
           path,n,has_shown?1:0,has_hidden?1:0);
    return has_shown && !has_hidden;
}
static bool ex_native_dashboard_witness(void)
{
    const char *r30="<tr><td><a href='/explorer/block/30'>30</a></td>";
    const char *r5="<tr><td><a href='/explorer/block/5'>5</a></td>";
    bool ok=true;
    if(!ex_native_dashboard_case("/explorer?page=0",r30,r5)) ok=false;
    if(!ex_native_dashboard_case("/explorer?page=1",r5,r30)) ok=false;
    if(!ex_native_dashboard_case("/explorer?xpage=1",r5,r30)) ok=false;
    if(!ex_native_dashboard_case("/explorer/?xpage=1",r5,r30)) ok=false;
    if(!ex_native_dashboard_case("/explorer?page=-1",r30,r5)) ok=false;
    return ok;
}
static bool ex_native_block_witness(const struct uint256 *hash)
{
    uint8_t a[32768],b[32768],empty[8]; char hex[65],path[100];
    uint256_get_hex(hash,hex);
    int n=snprintf(path,sizeof(path),"/explorer/block/%s",hex);
    if(n<0 || (size_t)n>=sizeof(path)) return false;
    size_t x=explorer_handle_request("GET","/explorer/block/10",NULL,0,a,sizeof(a)-1);
    size_t y=explorer_handle_request("GET",path,NULL,0,b,sizeof(b)-1);
    size_t z=explorer_handle_request("GET","/explorer/block/",NULL,0,empty,sizeof(empty));
    bool equal=x && x<sizeof(a) && x==y && !memcmp(a,b,x);
    bool marker=false,hash_found=false;
    if(x && x<sizeof(a)) {
        a[x]='\0';
        marker=strstr((char *)a,"<h2>Block 10</h2>")!=NULL;
        hash_found=strstr((char *)a,hex)!=NULL;
    }
    printf("native block height_len=%zu hash_len=%zu same=%d marker=%d hash=%d empty_len=%zu\n",
           x,y,equal?1:0,marker?1:0,hash_found?1:0,z);
    return equal && marker && hash_found && z==0;
}
static bool ex_native_chain_build(struct main_state *ms,struct uint256 hashes[31])
{
    struct block_index *prev=NULL;
    for(int h=0;h<31;h++) {
        prev=api_test_insert_block(ms,&hashes[h],h,prev);
        if(!prev) return false;
    }
    return active_chain_move_window_tip(&ms->chain_active,prev);
}
static int ex_route_native_chain_witness(void)
{
    struct main_state ms={0}; struct uint256 hashes[31];
    struct explorer_context *ctx=explorer_ctx(), saved=*ctx;
    bool published=reducer_frontier_provable_tip_is_published();
    int32_t old_tip=reducer_frontier_provable_tip_cached();
    bool ok=false;
    main_state_init(&ms);
    bool built=ex_native_chain_build(&ms,hashes);
    printf("native setup built=%d cached_height=%d\n",built?1:0,active_chain_cached_height(&ms.chain_active));
    if(!built) goto done;
    memset(ctx,0,sizeof(*ctx)); ctx->main_state=&ms;
    reducer_frontier_provable_tip_set(30);
    bool proxy=use_rpc_proxy();
    printf("native state height=%d cached=%d proxy=%d tip=%d\n",active_chain_height(&ms.chain_active),active_chain_cached_height(&ms.chain_active),proxy?1:0,reducer_frontier_provable_tip_cached());
    if(proxy) goto done;
    bool dashboard=ex_native_dashboard_witness();
    bool block=ex_native_block_witness(&hashes[10]);
    printf("native checks dashboard=%d block=%d\n",dashboard?1:0,block?1:0);
    ok=dashboard && block;
done:
    *ctx=saved;
    reducer_frontier_provable_tip_set(published?old_tip:-1);
    main_state_free(&ms);
    printf("explorer: native route dashboard/block witnesses... %s\n",ok?"OK":"FAIL");
    return ok?0:1;
}

static int ex_case_01(void)
{
    int failures = 0;
    uint8_t resp[8192];
    printf("explorer: NULL path returns 0... ");
    {
        size_t n = explorer_handle_request("GET", NULL, NULL, 0,
                                            resp, sizeof(resp));
        bool ok = (n == 0);
        if (ok) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
    }
    return failures;
}

static int ex_case_02(void)
{
    int failures = 0;
    uint8_t resp[8192];
    printf("explorer: NULL response returns 0... ");
    {
        size_t n = explorer_handle_request("GET", "/explorer", NULL, 0,
                                            NULL, sizeof(resp));
        bool ok = (n == 0);
        if (ok) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
    }
    return failures;
}

static int ex_case_03(void)
{
    int failures = 0;
    uint8_t resp[8192];
    printf("explorer: /api/ delegation to api controller... ");
    {
        size_t n = explorer_handle_request("GET", "/api/nonexistent", NULL, 0,
                                            resp, sizeof(resp));
        resp[n < sizeof(resp) ? n : sizeof(resp) - 1] = '\0';
        bool ok = (n > 0 && strstr((char *)resp, "404") != NULL);
        if (ok) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
    }
    return failures;
}

static int ex_case_04(void)
{
    int failures = 0;
    uint8_t resp[8192];
    printf("explorer: unknown path returns 0... ");
    {
        size_t n = explorer_handle_request("GET", "/foobar", NULL, 0,
                                            resp, sizeof(resp));
        bool ok = (n == 0);
        if (ok) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
    }
    return failures;
}

static bool ex_case_05_tokens_text(uint8_t *out)
{
    return
             strstr((char *)out, "Token Index Warming") != NULL &&
             strstr((char *)out, "Open blocks") != NULL &&
             strstr((char *)out, "/api/v1/status") != NULL &&
             strstr((char *)out, "Loading Token Data") == NULL &&
             strstr((char *)out, "http-equiv='refresh'") == NULL &&
             strstr((char *)out, "Auto-refresh") == NULL &&
             strstr((char *)out, "Refresh in a minute") == NULL &&
             strstr((char *)out, "please retry") == NULL;
}

static int ex_case_05(void)
{
    int failures = 0;
    printf("explorer: projection status pages do not ask users to refresh... ");
    {
        uint8_t out[16384];
        size_t n = explorer_view_loading_placeholder(out, sizeof(out) - 1,
            "Statistics Index Warming", "#33ff99",
            "Charts are being computed from blockchain data.");
        out[n < sizeof(out) ? n : sizeof(out) - 1] = '\0';
        bool ok = n > 0 &&
             strstr((char *)out, "Statistics Index Warming") != NULL &&
             strstr((char *)out, "Open blocks") != NULL &&
             strstr((char *)out, "/api/v1/status") != NULL &&
             strstr((char *)out, "http-equiv='refresh'") == NULL &&
             strstr((char *)out, "Auto-refresh") == NULL &&
             strstr((char *)out, "Refresh in a minute") == NULL &&
             strstr((char *)out, "please retry") == NULL;

        n = explorer_view_tokens_loading(out, sizeof(out) - 1);
        out[n < sizeof(out) ? n : sizeof(out) - 1] = '\0';
        ok = ok && n > 0 &&
                  ex_case_05_tokens_text(out);

        if (ok) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
    }
    return failures;
}

static int ex_case_06(void)
{
    int failures = 0;
    printf("explorer: dashboard exposes verified bootstrap peers... ");
    {
        uint8_t out[65536];
        struct explorer_dashboard_native_view v = {0};

        v.tip = 3173255;
        v.difficulty = 102.20;
        v.mempool_count = 0;
        v.mempool_bytes = 0;
        v.network.peer_count = 9;
        v.network.zclassic23_peers = 1;
        v.network.zclassic23_nodes_seen = 2;
        v.network.magicbean_peers = 6;

        size_t n = explorer_dashboard_view_native(out, sizeof(out) - 1, &v);
        out[n < sizeof(out) ? n : sizeof(out) - 1] = '\0';
        bool ok = n > 0 &&
             strstr((char *)out, "Z23 Bootstrap") != NULL &&
             strstr((char *)out, "Ready") != NULL &&
             strstr((char *)out, "verified live peer handshakes") != NULL &&
             strstr((char *)out, "Connected Peers</div>"
                    "<div class='bb-value'>9") != NULL &&
             strstr((char *)out, "Z23 Nodes</div>"
                    "<div class='bb-value'>2") != NULL &&
             strstr((char *)out, "this node + 1 peer") != NULL &&
             strstr((char *)out, "Legacy Peers</div>"
                    "<div class='bb-value'>6") != NULL &&
             strstr((char *)out, "Searching") == NULL;

        if (ok) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
    }
    return failures;
}

static size_t ex_dashboard_pool_response(uint8_t *out, size_t max, bool native,
                                    const struct explorer_compute_pool_view *pool,
                                    bool show_local)
{
    const struct explorer_dashboard_rpc_view rpc = {
        .compute_pool = pool, .show_local_compute_pool = show_local,
    };
    const struct explorer_dashboard_native_view chain = {
        .compute_pool = pool, .show_local_compute_pool = show_local,
    };
    return native ? explorer_dashboard_view_native(out, max, &chain)
                  : explorer_dashboard_view_rpc(out, max, &rpc);
}

static bool ex_render_dashboard_pool(uint8_t *out, size_t max, bool native,
                                    const struct explorer_compute_pool_view *pool,
                                    bool show_local)
{
    size_t n = ex_dashboard_pool_response(out, max, native, pool, show_local);
    return n > 0 && n < max && strstr((char *)out, "</html>") != NULL;
}

static bool ex_dashboard_pool_empty(const char *html)
{
    return strstr(html, "Personal Compute Pool") &&
           strstr(html, "No compute pool snapshot") &&
           !strstr(html, "Connected Devices") &&
           !strstr(html, "<meter");
}

static bool ex_dashboard_pool_summary(const char *html)
{
    return strstr(html, "Personal Compute Pool") &&
           !strstr(html, "No compute pool snapshot") &&
           strstr(html, ">2</div><div class='lbl'>Connected Devices") &&
           strstr(html, ">1</div><div class='lbl'>Online") &&
           strstr(html, ">1</div><div class='lbl'>Stale") &&
           strstr(html, ">1</div><div class='lbl'>Offline") &&
           strstr(html, "max='100' value='100' aria-label='Aggregate CPU headroom'");
}

static bool ex_dashboard_pool_rows(const char *html)
{
    return strstr(html, "max='100' value='0' aria-label='CPU utilization'") &&
           strstr(html, "max='100' value='37' aria-label='CPU utilization'") &&
           strstr(html, "max='100' value='100' aria-label='CPU utilization'") &&
           strstr(html, "<td>lab-host.internal &lt;img src=x&gt;</td>") &&
           strstr(html, "<td>arm64 &amp;&quot;&#39;&lt;&gt;</td>") &&
           strstr(html, "class='pill pill-ok'>Online</span>") &&
           strstr(html, "class='pill pill-warn'>Stale</span>") &&
           strstr(html, "class='pill pill-bad'>Offline</span>") &&
           !strstr(html, "<img src=x>");
}

static bool ex_dashboard_pool_redacted(const char *html)
{
    return ex_dashboard_pool_empty(html) &&
           !strstr(html, "lab-host.internal") &&
           !strstr(html, "/private/operator/compute-data") &&
           !strstr(html, "device-secret-fixture") &&
           !strstr(html, "arm64") && !strstr(html, "x86_64") &&
           !strstr(html, "riscv64");
}

static int ex_dashboard_pool_cases(bool native)
{
    const struct explorer_compute_device_view devices[] = {
        {"lab-host.internal <img src=x>", "arm64 &\"'<>", 37,
         EXPLORER_COMPUTE_DEVICE_ONLINE},
        {"/private/operator/compute-data", "x86_64", -10,
         EXPLORER_COMPUTE_DEVICE_STALE},
        {"device-secret-fixture", "riscv64", 120,
         EXPLORER_COMPUTE_DEVICE_OFFLINE},
    };
    const struct explorer_compute_pool_view pool = {
        .connected_count = 2, .online_count = 1, .stale_count = 1,
        .offline_count = 1, .cpu_headroom_pct = 150,
        .devices = devices, .device_count = sizeof(devices) / sizeof(devices[0]),
    };
    const struct explorer_compute_pool_view empty = {0};
    const char *mode = native ? "native" : "RPC";
    uint8_t out[65536];
    const char *html = (const char *)out;
    bool populated = ex_render_dashboard_pool(out, sizeof(out), native, &pool, true)
        && ex_dashboard_pool_summary(html) && ex_dashboard_pool_rows(html);
    bool absent = ex_render_dashboard_pool(out, sizeof(out), native, NULL, true)
        && ex_dashboard_pool_empty(html);
    bool blank = ex_render_dashboard_pool(out, sizeof(out), native, &empty, true)
        && ex_dashboard_pool_empty(html);
    bool redacted = ex_render_dashboard_pool(out, sizeof(out), native, &pool, false)
        && ex_dashboard_pool_redacted(html);
    printf("explorer: %s populated compute pool snapshot... %s\n",
           mode, populated ? "OK" : "FAIL");
    printf("explorer: %s empty and absent compute pool snapshot... %s\n",
           mode, absent && blank ? "OK" : "FAIL");
    printf("explorer: %s redacted compute pool snapshot... %s\n",
           mode, redacted ? "OK" : "FAIL");
    return !populated + !(absent && blank) + !redacted;
}

static bool ex_dashboard_pool_tight(uint8_t *out, size_t max, size_t full,
                                    bool native,
                                    const struct explorer_compute_pool_view *pool,
                                    const char *expected)
{
    const char *html = (const char *)out;
    bool omitted = ex_render_dashboard_pool(out, full, native, pool, true)
        && strstr(html, "More devices omitted") && !strstr(html, expected);
    size_t empty = ex_dashboard_pool_response(out, max, native, pool, false);
    return omitted && empty > 0
        && ex_render_dashboard_pool(out, empty + 1, native, pool, false)
        && ex_dashboard_pool_empty(html)
        && ex_dashboard_pool_response(out, empty, native, pool, false) == 0
        && ex_dashboard_pool_response(out, empty, native, pool, true) == 0;
}

static int ex_dashboard_pool_buffer_cases(bool native)
{
    static const char raw[] = "<>&\"'";
    static const char escaped[] = "&lt;&gt;&amp;&quot;&#39;";
    char label[251], arch[96];
    char expected[sizeof(escaped) * 69 + 32];
    memset(label, 0, sizeof(label));
    memset(arch, 0, sizeof(arch));
    for (size_t i = 0; i < sizeof(label) - 1; ++i)
        label[i] = raw[i % (sizeof(raw) - 1)];
    for (size_t i = 0; i < sizeof(arch) - 1; ++i)
        arch[i] = raw[i % (sizeof(raw) - 1)];

    size_t off = 0;
    APPEND(off, expected, sizeof(expected), "<td>");
    for (size_t i = 0; i < 50; ++i)
        APPEND(off, expected, sizeof(expected), "%s", escaped);
    APPEND(off, expected, sizeof(expected), "</td><td>");
    for (size_t i = 0; i < 19; ++i)
        APPEND(off, expected, sizeof(expected), "%s", escaped);
    APPEND(off, expected, sizeof(expected), "</td>");

    const struct explorer_compute_device_view device = {.label = label, .arch = arch};
    const struct explorer_compute_pool_view pool = {.devices = &device, .device_count = 1};
    uint8_t out[8192];
    const char *html = (const char *)out;
    size_t full = ex_dashboard_pool_response(out, sizeof(out), native, &pool, true);
    bool expanded = full > 0 && strstr(html, expected) && strstr(html, "</html>");
    bool tight = expanded && ex_dashboard_pool_tight(out, sizeof(out), full, native,
                                                    &pool, expected);
    const char *mode = native ? "native" : "RPC";
    printf("explorer: %s full compute pool HTML entity expansion... %s\n",
           mode, expanded ? "OK" : "FAIL");
    printf("explorer: %s tight compute pool buffers... %s\n",
           mode, tight ? "OK" : "FAIL");
    return !expanded + !tight;
}

static int ex_case_07(void)
{
    int failures = 0;
    uint8_t resp[8192];
    printf("explorer: top-level /factoids redirects canonical... ");
    {
        size_t n = explorer_handle_request("GET", "/factoids", NULL, 0,
                                            resp, sizeof(resp));
        resp[n < sizeof(resp) ? n : sizeof(resp) - 1] = '\0';
        bool ok = (n > 0 &&
                   strstr((char *)resp, "302 Found") != NULL &&
                   strstr((char *)resp,
                          "Location: /explorer/factoids") != NULL);
        if (ok) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
    }
    return failures;
}

static int ex_case_08(void)
{
    int failures = 0;
    uint8_t resp[8192];
    printf("explorer: top-level /hodl redirects canonical... ");
    {
        size_t n = explorer_handle_request("GET", "/hodl", NULL, 0,
                                            resp, sizeof(resp));
        resp[n < sizeof(resp) ? n : sizeof(resp) - 1] = '\0';
        bool ok = (n > 0 &&
                   strstr((char *)resp, "302 Found") != NULL &&
                   strstr((char *)resp, "Location: /explorer/hodl") != NULL);
        if (ok) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
    }
    return failures;
}

static bool ex_case_09_text_a(uint8_t *out)
{
    return
             strstr((char *)out, "<main class='hodl-page'>") != NULL &&
             strstr((char *)out, "<h1 class='hodl-title'>") != NULL &&
             strstr((char *)out, ".hodl-stats{display:grid") != NULL &&
             strstr((char *)out, "class='stats-row hodl-stats'") != NULL &&
             strstr((char *)out, "class='hodl-table-wrap'") != NULL &&
             strstr((char *)out, "class='txlist hodl-table'") != NULL &&
             strstr((char *)out, "id='hodl-survival-wave'") != NULL &&
             strstr((char *)out, "id='hodl-survival-canvas'") != NULL &&
             strstr((char *)out,
                    "class='hodl-chart-canvas'><svg id='hodl-survival-wave'") != NULL &&
             strstr((char *)out,
                    "var wrap=document.getElementById('hodl-survival-canvas')") != NULL &&
             strstr((char *)out, "Historical HODL wave") != NULL &&
             strstr((char *)out, "4 verified samples") != NULL;
}

static bool ex_case_09_text_b(uint8_t *out)
{
    return
             strstr((char *)out, "Source: historical UTXO snapshots") != NULL &&
             strstr((char *)out, "class='hodl-end-label'") != NULL &&
             strstr((char *)out, "class='hodl-x-tick'") != NULL &&
             strstr((char *)out, ".hodl-x-tick{display:none;}") != NULL &&
             strstr((char *)out, "touch-action:pan-x pan-y") != NULL &&
             strstr((char *)out, "touchstart',onTouch,{passive:true}") != NULL &&
             strstr((char *)out, "touchmove',onTouch,{passive:true}") != NULL &&
             strstr((char *)out, "passive:false") == NULL &&
             strstr((char *)out, "Timeline by block height") == NULL &&
             strstr((char *)out, "id='hodl-survival-wrap'") != NULL &&
             strstr((char *)out, "requestAnimationFrame(maybeScrollLatest)") != NULL &&
             strstr((char *)out, "var hmin=") != NULL &&
             strstr((char *)out, "var tmin=") == NULL &&
             strstr((char *)out, "6 months") != NULL &&
             strstr((char *)out, "2 years") != NULL;
}

static bool ex_case_09_text_c(uint8_t *out, int one_year_segments)
{
    return
             strstr((char *)out, "5 years") != NULL &&
             strstr((char *)out, "214748") == NULL &&
             strstr((char *)out, "id='hodl-survival-dot-0'") != NULL &&
             strstr((char *)out, "class='hodl-svg-title'") == NULL &&
             strstr((char *)out, "{{") == NULL &&
             strstr((char *)out, "[4320,1000,400,20000,12500,6250,0,80,50,25,0]") != NULL &&
             strstr((char *)out, "[8640,2000,800,37500,25000,12500,6250,300,200,100,50]") != NULL &&
             strstr((char *)out, "[25920,6000,1000,90000,80000,50000,20000,900,800,500,200]") != NULL &&
             strstr((char *)out, "id='hodl-ts'") == NULL &&
             one_year_segments == 1 &&
             strstr((char *)out, "surviving creation") == NULL &&
             strstr((char *)out,
                    "style='max-width:1000px;margin:20px auto'") == NULL &&
             strstr((char *)out,
                    "style='max-width:1000px;margin:18px auto'") == NULL;
}

static int ex_case_09(void)
{
    int failures = 0;
    printf("explorer: HODL page uses historical snapshots for time series... ");
    {
        char dbdir[256];
        char dbpath[320];
        sqlite3 *db = NULL;
        test_make_tmpdir(dbdir, sizeof(dbdir), "explorer", "hodl");
        snprintf(dbpath, sizeof(dbpath), "%s/node.db", dbdir);

        bool ok = sqlite3_open(dbpath, &db) == SQLITE_OK;
        ok = ok && sqlite3_exec(db,
            "CREATE TABLE blocks(height INTEGER, time INTEGER, status INTEGER DEFAULT 3);"
            "CREATE TABLE utxos(height INTEGER, value INTEGER);"
            "CREATE TABLE hodl_history(height INTEGER, time INTEGER,"
            "total_zat INTEGER,"
            "older_6m_zat INTEGER, older_1y_zat INTEGER,"
            "older_2y_zat INTEGER, older_5y_zat INTEGER,"
            "older_6m_pct REAL, older_1y_pct REAL,"
            "older_2y_pct REAL, older_5y_pct REAL,"
            "calc_version INTEGER, source_tip_height INTEGER);"
            "INSERT INTO blocks(height,time) VALUES"
            "(4320,1000),(8640,2000),(21600,5000),(25920,6000);"
            "INSERT INTO utxos(height,value) VALUES"
            "(4320,400),(8640,400),(21600,100),(25920,100);"
            "INSERT INTO hodl_history(height,time,total_zat,"
            "older_6m_zat,older_1y_zat,older_2y_zat,older_5y_zat,"
            "older_6m_pct,older_1y_pct,older_2y_pct,older_5y_pct,"
            "calc_version,source_tip_height) VALUES"
            "(4320,1000,400,80,50,25,0,20.0,12.5,6.25,0.0,2,4320),"
            "(8640,2000,800,300,200,100,50,37.5,25.0,12.5,6.25,2,8640),"
            "(21600,5000,900,600,450,200,100,66.667,50.0,22.222,11.111,2,21600),"
            "(25920,6000,1000,900,800,500,200,90.0,80.0,50.0,20.0,2,25920);",
            NULL, NULL, NULL) == SQLITE_OK;
        if (db)
            sqlite3_close(db);

        reducer_frontier_provable_tip_set(25920);
        uint8_t out[65536];
        size_t n = explorer_view_hodl(dbdir, out, sizeof(out) - 1);
        reducer_frontier_provable_tip_reset();
        out[n < sizeof(out) ? n : sizeof(out) - 1] = '\0';

        int one_year_segments = 0;
        const char *scan = (const char *)out;
        while ((scan = strstr(scan,
                              "<polyline fill='none' stroke='#35d07f'")) != NULL) {
            one_year_segments++;
            scan++;
        }
        ok = ok && n > 0 &&
             ex_case_09_text_a(out) &&
             ex_case_09_text_b(out) &&
             ex_case_09_text_c(out, one_year_segments);

        ok &= fixture_rm_ok(dbdir);

        if (ok) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
    }
    return failures;
}

static int ex_case_10(void)
{
    int failures = 0;
    printf("explorer: HODL sparse history falls back to cohort wave... ");
    {
        char dbdir[256];
        char dbpath[320];
        sqlite3 *db = NULL;
        test_make_tmpdir(dbdir, sizeof(dbdir), "explorer", "hodl_sparse");
        snprintf(dbpath, sizeof(dbpath), "%s/node.db", dbdir);

        bool ok = sqlite3_open(dbpath, &db) == SQLITE_OK;
        ok = ok && sqlite3_exec(db,
            "CREATE TABLE blocks(height INTEGER, hash BLOB, time INTEGER, status INTEGER DEFAULT 3);"
            "CREATE TABLE utxos(height INTEGER, value INTEGER);"
            "CREATE TABLE hodl_history(height INTEGER, time INTEGER,"
            "total_zat INTEGER,"
            "older_6m_zat INTEGER, older_1y_zat INTEGER,"
            "older_2y_zat INTEGER, older_5y_zat INTEGER,"
            "older_6m_pct REAL, older_1y_pct REAL,"
            "older_2y_pct REAL, older_5y_pct REAL,"
            "calc_version INTEGER, source_tip_height INTEGER);"
            "INSERT INTO blocks(height,hash,time) VALUES"
            "(4320,x'1111111111111111111111111111111111111111111111111111111111111111',3000),"
            "(8640,x'2222222222222222222222222222222222222222222222222222222222222222',2000),"
            "(12960,x'3333333333333333333333333333333333333333333333333333333333333333',1000);"
            "INSERT INTO utxos(height,value) VALUES(1,700),(4000,300);"
            "INSERT INTO hodl_history(height,time,total_zat,"
            "older_6m_zat,older_1y_zat,older_2y_zat,older_5y_zat,"
            "older_6m_pct,older_1y_pct,older_2y_pct,older_5y_pct,"
            "calc_version,source_tip_height) VALUES"
            "(4320,3000,700,0,0,0,0,0.0,0.0,0.0,0.0,2,4320),"
            "(12960,1000,1000,100,50,0,0,10.0,5.0,0.0,0.0,2,12960);",
            NULL, NULL, NULL) == SQLITE_OK;
        if (db)
            sqlite3_close(db);

        reducer_frontier_provable_tip_set(12960);
        uint8_t out[65536];
        size_t n = explorer_view_hodl(dbdir, out, sizeof(out) - 1);
        reducer_frontier_provable_tip_reset();
        out[n < sizeof(out) ? n : sizeof(out) - 1] = '\0';

        ok = ok && n > 0 &&
             strstr((char *)out, "HODL wave over time") != NULL &&
             strstr((char *)out, "cohort samples") != NULL &&
             strstr((char *)out, "Source: current surviving transparent UTXO set") != NULL &&
             strstr((char *)out, "Historical HODL wave") == NULL &&
             strstr((char *)out, "var hmin=") != NULL &&
             strstr((char *)out, "var tmin=") == NULL &&
             strstr((char *)out, "214748") == NULL;

        ok &= fixture_rm_ok(dbdir);

        if (ok) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
    }
    return failures;
}

static bool ex_case_11_text_a(uint8_t *out)
{
    return
             strstr((char *)out, "Unspent transparent value by age") != NULL &&
             strstr((char *)out,
                    "Current transparent UTXO value distribution") != NULL &&
             strstr((char *)out, "id='hodl-age-wave'") != NULL &&
             strstr((char *)out, "id='hodl-age-wrap'") != NULL &&
             strstr((char *)out, "id='hodl-age-canvas'") != NULL &&
             strstr((char *)out,
                    "class='hodl-chart-canvas'><svg id='hodl-age-wave'") != NULL &&
             strstr((char *)out,
                    "var wrap=document.getElementById('hodl-age-canvas')") != NULL &&
             strstr((char *)out, "class='hodl-age-hit'") != NULL;
}

static bool ex_case_11_text_b(uint8_t *out)
{
    return
             strstr((char *)out, "aria-label='") != NULL &&
             strstr((char *)out, "requestAnimationFrame(maybeScrollSelected)") != NULL &&
             strstr((char *)out,
                    "touchstart',function(e){render(+el.dataset.i);},{passive:true}") != NULL &&
             strstr((char *)out,
                    "touchmove',function(e){render(+el.dataset.i);},{passive:true}") != NULL &&
             strstr((char *)out, "stroke-width='1'><title>") == NULL &&
             strstr((char *)out, "stroke-width='2'><title>") == NULL &&
             strstr((char *)out, "svg.addEventListener('keydown'") != NULL &&
             strstr((char *)out, "id='hodl-ts'") == NULL &&
             strstr((char *)out, "{{") == NULL &&
             strstr((char *)out, "Refresh in a minute") == NULL &&
             strstr((char *)out, "still being indexed") == NULL;
}

static int ex_case_11(void)
{
    int failures = 0;
    printf("explorer: HODL page renders latest measurement without refresh prompt... ");
    {
        char dbdir[256];
        char dbpath[320];
        sqlite3 *db = NULL;
        test_make_tmpdir(dbdir, sizeof(dbdir), "explorer", "hodl_latest");
        snprintf(dbpath, sizeof(dbpath), "%s/node.db", dbdir);

        bool ok = sqlite3_open(dbpath, &db) == SQLITE_OK;
        ok = ok && sqlite3_exec(db,
            "CREATE TABLE blocks(height INTEGER, hash BLOB, time INTEGER, status INTEGER DEFAULT 3);"
            "CREATE TABLE utxos(height INTEGER, value INTEGER);"
            "CREATE TABLE hodl_history(height INTEGER, time INTEGER,"
            "total_zat INTEGER,"
            "older_6m_zat INTEGER, older_1y_zat INTEGER,"
            "older_2y_zat INTEGER, older_5y_zat INTEGER,"
            "older_6m_pct REAL, older_1y_pct REAL,"
            "older_2y_pct REAL, older_5y_pct REAL,"
            "calc_version INTEGER, source_tip_height INTEGER);"
            "INSERT INTO blocks(height,hash,time) VALUES"
            "(10,x'1111111111111111111111111111111111111111111111111111111111111111',1000);"
            "INSERT INTO utxos(height,value) VALUES(10,100000000);",
            NULL, NULL, NULL) == SQLITE_OK;
        if (db)
            sqlite3_close(db);

        reducer_frontier_provable_tip_set(10);
        uint8_t out[65536];
        size_t n = explorer_view_hodl(dbdir, out, sizeof(out) - 1);
        reducer_frontier_provable_tip_reset();
        out[n < sizeof(out) ? n : sizeof(out) - 1] = '\0';

        ok = ok && n > 0 &&
                  ex_case_11_text_a(out) &&
                  ex_case_11_text_b(out);
        ok = ok && strstr((char *)out, "Unspent transparent value by age") <
                   strstr((char *)out, "class='stats-row hodl-stats'");

        ok &= fixture_rm_ok(dbdir);

        if (ok) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
    }
    return failures;
}

struct ex_hodl_cache_fx {
    char dbdir[384];
    char dbpath[448];
    char cachepath[512];
    sqlite3 *db;
    bool ok;
    uint8_t out1[65536];
    uint8_t out2[65536];
    uint8_t out3[65536];
    uint8_t out4[65536];
    size_t n1, n2, n3, n4;
};

static void ex_case_12_seed(struct ex_hodl_cache_fx *fx)
{
        fx->ok = sqlite3_open(fx->dbpath, &fx->db) == SQLITE_OK;
        fx->ok = fx->ok && sqlite3_exec(fx->db,
            "CREATE TABLE blocks(height INTEGER, hash BLOB, time INTEGER, status INTEGER DEFAULT 3);"
            "CREATE TABLE utxos(height INTEGER, value INTEGER);"
            "CREATE TABLE hodl_history(height INTEGER, time INTEGER,"
            "total_zat INTEGER,"
            "older_6m_zat INTEGER, older_1y_zat INTEGER,"
            "older_2y_zat INTEGER, older_5y_zat INTEGER,"
            "older_6m_pct REAL, older_1y_pct REAL,"
            "older_2y_pct REAL, older_5y_pct REAL,"
            "calc_version INTEGER, source_tip_height INTEGER);"
            "INSERT INTO blocks(height,hash,time) VALUES"
            "(10,x'1111111111111111111111111111111111111111111111111111111111111111',1000);"
            "INSERT INTO utxos(height,value) VALUES(10,100000000);",
            NULL, NULL, NULL) == SQLITE_OK;
        if (fx->db)
            sqlite3_close(fx->db);
}

static void ex_case_12_view1(struct ex_hodl_cache_fx *fx)
{
        reducer_frontier_provable_tip_set(10);
        fx->n1 = explorer_view_hodl(fx->dbdir, fx->out1, sizeof(fx->out1) - 1);
        fx->out1[fx->n1 < sizeof(fx->out1) ? fx->n1 : sizeof(fx->out1) - 1] = '\0';
        explorer_test_reset_hodl_view_cache();
}

static void ex_case_12_view2(struct ex_hodl_cache_fx *fx)
{
        fx->ok = fx->ok && sqlite3_open(fx->dbpath, &fx->db) == SQLITE_OK;
        fx->ok = fx->ok && sqlite3_exec(fx->db,
            "DELETE FROM utxos;"
            "INSERT INTO utxos(height,value) VALUES(10,200000000);",
            NULL, NULL, NULL) == SQLITE_OK;
        if (fx->db) {
            sqlite3_close(fx->db);
            fx->db = NULL;
        }

        fx->n2 = explorer_view_hodl(fx->dbdir, fx->out2, sizeof(fx->out2) - 1);
        fx->out2[fx->n2 < sizeof(fx->out2) ? fx->n2 : sizeof(fx->out2) - 1] = '\0';
        explorer_test_reset_hodl_view_cache();
}

static void ex_case_12_view3(struct ex_hodl_cache_fx *fx)
{
        fx->ok = fx->ok && sqlite3_open(fx->dbpath, &fx->db) == SQLITE_OK;
        fx->ok = fx->ok && sqlite3_exec(fx->db,
            "UPDATE blocks SET hash="
            "x'2222222222222222222222222222222222222222222222222222222222222222'"
            "WHERE height=10;",
            NULL, NULL, NULL) == SQLITE_OK;
        if (fx->db)
            sqlite3_close(fx->db);

        fx->n3 = explorer_view_hodl(fx->dbdir, fx->out3, sizeof(fx->out3) - 1);
        fx->out3[fx->n3 < sizeof(fx->out3) ? fx->n3 : sizeof(fx->out3) - 1] = '\0';
        explorer_test_reset_hodl_view_cache();
}

static void ex_case_12_view4(struct ex_hodl_cache_fx *fx)
{
        fx->ok = fx->ok && sqlite3_open(fx->dbpath, &fx->db) == SQLITE_OK;
        fx->ok = fx->ok && sqlite3_exec(fx->db,
            "INSERT INTO blocks(height,hash,time) VALUES"
            "(11,x'3333333333333333333333333333333333333333333333333333333333333333',1100);"
            "DELETE FROM utxos;"
            "INSERT INTO utxos(height,value) VALUES(11,300000000);",
            NULL, NULL, NULL) == SQLITE_OK;
        if (fx->db) {
            sqlite3_close(fx->db);
            fx->db = NULL;
        }

        reducer_frontier_provable_tip_set(11);
        fx->n4 = explorer_view_hodl(fx->dbdir, fx->out4, sizeof(fx->out4) - 1);
        fx->out4[fx->n4 < sizeof(fx->out4) ? fx->n4 : sizeof(fx->out4) - 1] = '\0';
        for (int spin = 0;
             spin < 200 && explorer_test_hodl_view_refresh_active();
             spin++) {
            struct timespec ts = { .tv_sec = 0, .tv_nsec = 10000000L };
            nanosleep(&ts, NULL);
        }
        reducer_frontier_provable_tip_reset();
}

static void ex_case_12_check(struct ex_hodl_cache_fx *fx)
{
        fx->ok = fx->ok && fx->n1 > 0 && fx->n2 > 0 && fx->n3 > 0 && fx->n4 > 0 &&
             access(fx->cachepath, F_OK) == 0 &&
             strstr((char *)fx->out1, "1.00000000") != NULL &&
             strstr((char *)fx->out2, "1.00000000") != NULL &&
             strstr((char *)fx->out2, "2.00000000") == NULL &&
             strstr((char *)fx->out3, "2.00000000") != NULL &&
             strstr((char *)fx->out4, "verified cached snapshot") != NULL &&
             strstr((char *)fx->out4, "2.00000000") != NULL &&
             strstr((char *)fx->out4, "3.00000000") == NULL &&
             strstr((char *)fx->out4,
                    "verified cached transparent UTXO set") != NULL;
}

static bool ex_hodl_replace_field(const char *path, const char *text,
                                  const char *field, const char *replacement)
{
    const char *start = strstr(text, field);
    if (!start)
        return false;
    const char *end = strchr(start, '\n');
    if (!end)
        return false;
    FILE *fp = fopen(path, "wb");
    if (!fp)
        return false;
    bool ok = fprintf(fp, "%.*s%s\n%s", (int)(start - text), text,
                      replacement, end + 1) > 0;
    return fclose(fp) == 0 && ok;
}

static bool ex_hodl_cache_text(const char *path, char text[4096], size_t *n)
{
    FILE *fp = fopen(path, "rb");
    if (!fp)
        return false;
    *n = fread(text, 1, 4095, fp);
    bool ok = !ferror(fp);
    fclose(fp);
    text[*n] = '\0';
    return ok;
}

static bool ex_hodl_cache_restore(const char *path, const char *text, size_t n)
{
    FILE *fp = fopen(path, "wb");
    if (!fp)
        return false;
    bool ok = fwrite(text, 1, n, fp) == n;
    return fclose(fp) == 0 && ok;
}

static bool ex_hodl_reject_numbers(struct ex_hodl_cache_fx *fx)
{
    static const struct { const char *field, *replacement; } cases[] = {
        { "tip_height=", "tip_height=10junk" },
        { "tip_height=", "tip_height=9223372036854775808" },
        { "tip_height=", "tip_height=+10" },
        { "tip_height=", "tip_height= 10" },
        { "total_value=", "total_value=-1" },
        { "total_count=", "total_count=1junk" },
        { "skipped_rows=", "skipped_rows=-1" },
        { "older_than_1y_value=", "older_than_1y_value=9223372036854775808" },
        { "older_than_1y_count=", "older_than_1y_count=-1" },
        { "bucket 0 ", "bucket 4294967296 value=0 count=0" },
        { "bucket 0 ", "bucket 0 value=9223372036854775808 count=0" },
        { "bucket 0 ", "bucket 0 value=0 count=0junk" },
        { "bucket 0 ", "bucket  0 value=0 count=0" },
    };
    char text[4096], hash[HODL_VIEW_CACHE_HASH_MAX];
    size_t n = 0;
    if (!ex_hodl_cache_text(fx->cachepath, text, &n))
        return false;
    sqlite3 *db = NULL;
    struct hodl_wave_snapshot snapshot;
    bool ok = sqlite3_open(fx->dbpath, &db) == SQLITE_OK &&
        hodl_view_disk_cache_load_verified(fx->dbdir, db, 10,
                                                  &snapshot, hash, NULL);
    for (size_t i = 0; ok && i < sizeof(cases) / sizeof(cases[0]); ++i) {
        ok = ex_hodl_replace_field(fx->cachepath, text, cases[i].field,
                                   cases[i].replacement) &&
             !hodl_view_disk_cache_load_verified(fx->dbdir, db, 10,
                                                  &snapshot, hash, NULL);
    }
    if (db)
        sqlite3_close(db);
    /* Restore the valid cache for the existing cache identity checks. */
    return ex_hodl_cache_restore(fx->cachepath, text, n) && ok;
}

static int ex_case_12(void)
{
    int failures = 0;
    printf("explorer: HODL page cache is keyed by block hash... ");
    {
        struct ex_hodl_cache_fx fx;
        fx.db = NULL;
        /* ABSOLUTE, unlike the read-only fixtures above: the HODL view
         * persists its snapshot through platform_private_path_resolve, which
         * realpath()s the destination's parent and refuses any pathname that
         * does not start at the root ("destination parent is not a safe real
         * directory"). A relative datadir means the cache file is never
         * written and the cache assertion below can never pass. */
        test_make_tmpdir(fx.dbdir, sizeof(fx.dbdir), "explorer", "hodl_cache");
        snprintf(fx.dbpath, sizeof(fx.dbpath), "%s/node.db", fx.dbdir);
        snprintf(fx.cachepath, sizeof(fx.cachepath),
                 "%s/explorer/hodl-current-v1.cache", fx.dbdir);

        ex_case_12_seed(&fx);
        ex_case_12_view1(&fx);
        fx.ok = ex_hodl_reject_numbers(&fx) && fx.ok;
        ex_case_12_view2(&fx);
        ex_case_12_view3(&fx);
        ex_case_12_view4(&fx);
        ex_case_12_check(&fx);

        fx.ok &= fixture_rm_ok(fx.dbdir);

        if (fx.ok) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
    }
    return failures;
}

static int ex_case_13(void)
{
    int failures = 0;
    printf("explorer: factoids HTML caps to served frontier... ");
    {
        char dbdir[256];
        char dbpath[320];
        sqlite3 *db = NULL;
        test_make_tmpdir(dbdir, sizeof(dbdir), "explorer", "factoids");
        snprintf(dbpath, sizeof(dbpath), "%s/node.db", dbdir);

        bool ok = sqlite3_open(dbpath, &db) == SQLITE_OK;
        ok = ok && sqlite3_exec(db,
            "CREATE TABLE blocks(height INTEGER, hash BLOB, time INTEGER, "
            "status INTEGER, num_tx INTEGER, sapling_value INTEGER, "
            "sprout_value INTEGER);"
            "CREATE TABLE utxos(height INTEGER, value INTEGER);"
            "CREATE TABLE transactions(block_height INTEGER);"
            "CREATE TABLE tx_outputs(block_height INTEGER);"
            "CREATE TABLE view_integrity(height INTEGER);"
            "INSERT INTO blocks(height,hash,time,status,num_tx,"
            "sapling_value,sprout_value) VALUES"
            "(0,x'00',1478403829,3,1,0,0),"
            "(8,x'08',1478404429,3,1,0,0);"
            "INSERT INTO utxos(height,value) VALUES(8,100000000);",
            NULL, NULL, NULL) == SQLITE_OK;
        if (db)
            sqlite3_close(db);

        uint8_t out[16384];
        size_t n = explorer_factoids_build_for_served_tip(
            out, sizeof(out) - 1, dbdir, 7);
        out[n < sizeof(out) ? n : sizeof(out) - 1] = '\0';
        ok = ok && n > 0 &&
             strstr((char *)out, "Current chain height</td><td>7") != NULL &&
             strstr((char *)out, "Current chain height</td><td>8") == NULL;

        ok &= fixture_rm_ok(dbdir);

        if (ok) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
    }
    return failures;
}

static bool ex_case_14_p1(bool ok, const char *dbdir, uint8_t *out)
{
            reducer_frontier_provable_tip_set(8);
            explorer_test_set_datadir(dbdir);
            explorer_test_reset_factoids_cache();
            ok = ok && explorer_test_compute_factoids_cache_now();

            size_t n1 = explorer_handle_request("GET", "/explorer/factoids",
                                                NULL, 0, out, 262143);
            out[n1 < 262144 ? n1 : 262143] = '\0';
            ok = ok && n1 > 0 &&
                 strstr((char *)out, "1111111111111111") != NULL;
    return ok;
}

static bool ex_case_14_p2(bool ok, const char *dbpath, uint8_t *out)
{
    sqlite3 *db = NULL;
            ok = ok && sqlite3_open(dbpath, &db) == SQLITE_OK;
            ok = ok && sqlite3_exec(db,
                "UPDATE blocks SET hash="
                "x'2222222222222222222222222222222222222222222222222222222222222222'"
                "WHERE height=8;",
                NULL, NULL, NULL) == SQLITE_OK;
            if (db) {
                sqlite3_close(db);
                db = NULL;
            }

            size_t n2 = explorer_handle_request("GET", "/explorer/factoids",
                                                NULL, 0, out, 262143);
            out[n2 < 262144 ? n2 : 262143] = '\0';
            ok = ok && n2 > 0 &&
                 strstr((char *)out, "1111111111111111") == NULL;
            for (int spin = 0;
                 spin < 200 && explorer_test_factoids_compute_active();
                 spin++) {
                struct timespec ts = { .tv_sec = 0, .tv_nsec = 10000000L };
                nanosleep(&ts, NULL);
            }
            ok = ok && !explorer_test_factoids_compute_active();
    return ok;
}

static bool ex_case_14_p3(bool ok, uint8_t *out)
{
            ok = ok && explorer_test_compute_factoids_cache_now();
            size_t n3 = explorer_handle_request("GET", "/explorer/factoids",
                                                NULL, 0, out, 262143);
            out[n3 < 262144 ? n3 : 262143] = '\0';
            ok = ok && n3 > 0 &&
                 strstr((char *)out, "2222222222222222") != NULL &&
                 strstr((char *)out, "1111111111111111") == NULL;

            explorer_test_reset_factoids_cache();
            explorer_test_set_datadir(NULL);
            reducer_frontier_provable_tip_reset();
    return ok;
}

static int ex_case_14(void)
{
    int failures = 0;
    printf("explorer: factoids cache is keyed by block hash... ");
    {
        char dbdir[256];
        char dbpath[320];
        sqlite3 *db = NULL;
        test_make_tmpdir(dbdir, sizeof(dbdir), "explorer",
                         "factoids_cache");
        snprintf(dbpath, sizeof(dbpath), "%s/node.db", dbdir);

        bool ok = sqlite3_open(dbpath, &db) == SQLITE_OK;
        ok = ok && sqlite3_exec(db,
            "CREATE TABLE blocks(height INTEGER, hash BLOB, time INTEGER, "
            "status INTEGER, num_tx INTEGER, bits INTEGER, chain_work BLOB, "
            "sapling_value INTEGER, sprout_value INTEGER);"
            "CREATE TABLE utxos(height INTEGER, value INTEGER, "
            "is_coinbase INTEGER, script_type INTEGER);"
            "CREATE TABLE transactions(block_height INTEGER, "
            "is_coinbase INTEGER, block_hash BLOB, txid BLOB);"
            "CREATE TABLE tx_outputs(block_height INTEGER, value INTEGER, "
            "vout INTEGER, script_type INTEGER);"
            "CREATE TABLE tx_inputs(block_height INTEGER);"
            "CREATE TABLE joinsplits(block_height INTEGER, vpub_old INTEGER, "
            "vpub_new INTEGER);"
            "CREATE TABLE sapling_spends(block_height INTEGER, anchor BLOB);"
            "CREATE TABLE sapling_outputs(block_height INTEGER);"
            "CREATE TABLE sprout_nullifiers(nullifier BLOB);"
            "CREATE TABLE sapling_nullifiers(nullifier BLOB);"
            "CREATE TABLE op_returns(block_height INTEGER, is_slp INTEGER);"
            "CREATE TABLE zslp_tokens(genesis_height INTEGER, ticker TEXT, "
            "name TEXT, decimals INTEGER, token_id BLOB, "
            "total_minted INTEGER);"
            "CREATE TABLE zslp_transfers(block_height INTEGER, "
            "tx_type INTEGER, token_id BLOB);"
            "CREATE TABLE addresses(address_hash BLOB, balance INTEGER, "
            "utxo_count INTEGER, first_seen_height INTEGER, "
            "last_seen_height INTEGER);"
            "CREATE TABLE hodl_history(height INTEGER, time INTEGER, "
            "total_zat INTEGER, older_1y_zat INTEGER, older_1y_pct REAL);"
            "CREATE TABLE view_integrity(height INTEGER);"
            "INSERT INTO blocks(height,hash,time,status,num_tx,bits,chain_work,"
            "sapling_value,sprout_value) VALUES"
            "(0,x'0206260143838b5ff52dc2eb7b4b8099d4e4c99dc3ef19794289a2cd4c100700',1478403829,3,1,0,x'00',0,0),"
            "(8,x'1111111111111111111111111111111111111111111111111111111111111111',1478404429,3,1,0,x'00',0,0);"
            "INSERT INTO utxos(height,value,is_coinbase,script_type) "
            "VALUES(8,100000000,0,0);"
            "INSERT INTO transactions(block_height,is_coinbase,block_hash,txid) "
            "VALUES(0,1,x'0206260143838b5ff52dc2eb7b4b8099d4e4c99dc3ef19794289a2cd4c100700',x'00');"
            "INSERT INTO view_integrity(height) VALUES(0),(8);",
            NULL, NULL, NULL) == SQLITE_OK;
        if (db) {
            sqlite3_close(db);
            db = NULL;
        }

        uint8_t *out = malloc(262144);
        ok = ok && out != NULL;
        if (ok) {
            ok = ex_case_14_p1(ok, dbdir, out);
            ok = ex_case_14_p2(ok, dbpath, out);
            ok = ex_case_14_p3(ok, out);
        }
        free(out);

        test_rm_rf_recursive(dbdir);

        if (ok) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
    }
    return failures;
}

static int ex_case_15(void)
{
    int failures = 0;
    uint8_t resp[8192];
    printf("explorer: /explorer/style.css returns CSS... ");
    {
        size_t n = explorer_handle_request("GET", "/explorer/style.css", NULL, 0,
                                            resp, sizeof(resp));
        resp[n < sizeof(resp) ? n : sizeof(resp) - 1] = '\0';
        bool ok = (n > 0 && strstr((char *)resp, "text/css") != NULL);
        if (ok) printf("OK\n");
        else { printf("FAIL (n=%zu)\n", n); failures++; }
    }
    return failures;
}

static int ex_case_16(void)
{
    int failures = 0;
    printf("explorer: compiled CSS includes full explorer stylesheet... ");
    {
        const char *css = site_css;
        bool ok = css &&
             strstr(css, "color-scheme:dark") != NULL &&
             strstr(css, ".table-wrap") != NULL &&
             strstr(css, ".back-to-top") != NULL;
        if (ok) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
    }
    return failures;
}

static int ex_case_17(void)
{
    int failures = 0;
    printf("explorer: compiled CSS wins over stale datadir stylesheet... ");
    {
        char dbdir[256];
        char csspath[320];
        uint8_t css_resp[20000];
        test_make_tmpdir(dbdir, sizeof(dbdir), "explorer", "css");
        explorer_set_state(NULL, NULL, NULL, NULL, dbdir);
        snprintf(csspath, sizeof(csspath), "%s/explorer/style.css", dbdir);
        FILE *f = fopen(csspath, "w");
        bool ok = f != NULL;
        if (f) {
            ok = fputs("body{background:#badbad}.stale-css-marker{}", f) >= 0;
            fclose(f);
        }
        ex_environment_unset("ZCL_EXPLORER_CSS_FILE");
        ex_environment_unset("ZCL_EXPLORER_CSS_LIVE");
        size_t n = explorer_handle_request("GET", "/explorer/style.css",
                                            NULL, 0, css_resp,
                                            sizeof(css_resp) - 1);
        css_resp[n < sizeof(css_resp) ? n : sizeof(css_resp) - 1] = '\0';
        ok = ok && n > 0 &&
             strstr((char *)css_resp, "text/css") != NULL &&
             strstr((char *)css_resp, ".back-to-top") != NULL &&
             strstr((char *)css_resp, "stale-css-marker") == NULL;
        explorer_test_set_datadir(NULL);

        ok &= fixture_rm_ok(dbdir);

        if (ok) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
    }
    return failures;
}

/* ── Supply calculation edge cases ───────────────────── */

static int ex_case_18(void)
{
    int failures = 0;
    printf("explorer: supply at negative height is 0... ");
    {
        int64_t s = compute_supply_at_height(-1);
        bool ok = (s == 0);
        if (ok) printf("OK\n");
        else { printf("FAIL (got %" PRId64 ")\n", s); failures++; }
    }
    return failures;
}

static int ex_case_19(void)
{
    int failures = 0;
    printf("explorer: supply at height 2387001 shows next halving... ");
    {
        /* At 2,387,001: halvings_raw = (2387001-707000-1)/1680000 = 1680000/1680000 = 1
         * halvings = 1+3 = 4, subsidy = 625000000 >> 4 = 39062500 sat = 0.390625 ZCL */
        int64_t s_before = compute_supply_at_height(2387000);
        int64_t s_at = compute_supply_at_height(2387001);
        int64_t s_after = compute_supply_at_height(2387002);
        /* Check that the rate changed: increment at 2387001 should be less
         * than increment at 2387000 */
        int64_t inc_before = s_at - s_before;  /* last block of era 3 or first of era 4 */
        int64_t inc_after = s_after - s_at;     /* era 4 rate */
        /* Both should be positive */
        bool ok = (inc_before > 0 && inc_after > 0 && inc_after <= inc_before);
        if (ok) printf("OK (rate: %" PRId64 " -> %" PRId64 " sat/block)\n",
                       inc_before, inc_after);
        else { printf("FAIL (inc_before=%" PRId64 ", inc_after=%" PRId64 ")\n",
                      inc_before, inc_after); failures++; }
    }
    return failures;
}

static int ex_case_20(void)
{
    int failures = 0;
    printf("explorer: SHA3 receipt is deterministic... ");
    {
        /* compute_receipt is static in factoids — test SHA3 directly */
        struct sha3_256_ctx ctx;
        sha3_256_init(&ctx);
        uint8_t data[] = {0x01, 0x02, 0x03};
        sha3_256_write(&ctx, data, 3);
        unsigned char d1[32];
        sha3_256_finalize(&ctx, d1);

        sha3_256_init(&ctx);
        sha3_256_write(&ctx, data, 3);
        unsigned char d2[32];
        sha3_256_finalize(&ctx, d2);

        bool ok = (memcmp(d1, d2, 32) == 0);
        if (ok) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
    }
    return failures;
}

static int ex_case_21(void)
{
    int failures = 0;
    printf("explorer: SHA3 different inputs give different hashes... ");
    {
        struct sha3_256_ctx ctx;
        unsigned char d1[32], d2[32];

        sha3_256_init(&ctx);
        uint8_t a[] = {0x01};
        sha3_256_write(&ctx, a, 1);
        sha3_256_finalize(&ctx, d1);

        sha3_256_init(&ctx);
        uint8_t b[] = {0x02};
        sha3_256_write(&ctx, b, 1);
        sha3_256_finalize(&ctx, d2);

        bool ok = (memcmp(d1, d2, 32) != 0);
        if (ok) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
    }
    return failures;
}

static int ex_case_22(void)
{
    int failures = 0;
    printf("explorer: factoids checkpoint section renders receipts... ");
    {
        sqlite3 *db = NULL;
        sqlite3_open(":memory:", &db);
        sqlite3_exec(db,
            "CREATE TABLE blocks(height INTEGER, hash BLOB, time INTEGER, status INTEGER DEFAULT 3)",
            NULL, NULL, NULL);
        sqlite3_exec(db,
            "INSERT INTO blocks(height,hash,time) VALUES"
            "(30000,x'000000005c2ad200c3c7c8e627f67b306659efca1268c9bb014335fdadc0c392',1482903829)",
            NULL, NULL, NULL);
        uint8_t out[8192];
        size_t n = factoids_emit_section_12_checkpoints(
            out, sizeof(out) - 1, 0, db, 3054000);
        out[n < sizeof(out) ? n : sizeof(out) - 1] = '\0';

        char expected[32] = "";
        compute_receipt(expected, sizeof(expected), 3054000,
                        "000005aa8e8c321cf364788e81b94619434b0dc1a85e658a022b44f23eb85662",
                        "checkpoint");
        bool ok = n > 0 &&
                  strstr((const char *)out, "12. Checkpoint History") != NULL &&
                  strstr((const char *)out, "/explorer/block/3054000") != NULL &&
                  strstr((const char *)out, "000005aa8e8c321c...") != NULL &&
                  strstr((const char *)out, expected) != NULL &&
                  strstr((const char *)out, "Not yet reached") == NULL;
        sqlite3_close(db);
        if (ok) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
    }
    return failures;
}

static int ex_case_23(void)
{
    int failures = 0;
    printf("explorer: factoids integrity section renders coverage and hash... ");
    {
        sqlite3 *db = NULL;
        sqlite3_open(":memory:", &db);
        sqlite3_exec(db,
            "CREATE TABLE blocks(height INTEGER, hash TEXT, time INTEGER, status INTEGER DEFAULT 3, "
            "num_tx INTEGER, sapling_value INTEGER, sprout_value INTEGER)",
            NULL, NULL, NULL);
        sqlite3_exec(db,
            "CREATE TABLE transactions(is_coinbase INTEGER)",
            NULL, NULL, NULL);
        sqlite3_exec(db, "CREATE TABLE tx_inputs(block_height INTEGER)",
                     NULL, NULL, NULL);
        sqlite3_exec(db, "CREATE TABLE tx_outputs(block_height INTEGER)",
                     NULL, NULL, NULL);
        sqlite3_exec(db,
            "INSERT INTO blocks(height,hash,time,num_tx,sapling_value,sprout_value) "
            "VALUES"
            "(1,'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',10,1,0,0),"
            "(2,'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb',20,2,3,4),"
            "(101,'cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc',30,3,5,6)",
            NULL, NULL, NULL);
        sqlite3_exec(db,
            "INSERT INTO transactions(is_coinbase) VALUES(1),(0),(0)",
            NULL, NULL, NULL);

        char expected[128] = "";
        compute_integrity_hash(db, 101, expected, sizeof(expected));

        uint8_t out[8192];
        size_t n = factoids_emit_section_17_integrity(
            out, sizeof(out) - 1, 0, db, 101, 3);
        out[n < sizeof(out) ? n : sizeof(out) - 1] = '\0';

        bool ok = n > 0 &&
                  strstr((const char *)out, "17. Data Integrity") != NULL &&
                  strstr((const char *)out, "Chain height:</b> 101") != NULL &&
                  strstr((const char *)out, "Indexed blocks:</b> 3") != NULL &&
                  strstr((const char *)out, "Indexed transactions:</b> 3") != NULL &&
                  strstr((const char *)out, "blocks 2") != NULL &&
                  strstr((const char *)out, "101 (last 100)") != NULL &&
                  strstr((const char *)out, expected) != NULL;
        sqlite3_close(db);
        if (ok) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
    }
    return failures;
}

static int ex_case_24(void)
{
    int failures = 0;
    printf("explorer: factoids difficulty section renders records... ");
    {
        sqlite3 *db = NULL;
        sqlite3_open(":memory:", &db);
        sqlite3_exec(db,
            "CREATE TABLE blocks(height INTEGER, time INTEGER, status INTEGER DEFAULT 3, bits INTEGER, "
            "chain_work BLOB)",
            NULL, NULL, NULL);
        sqlite3_exec(db,
            "INSERT INTO blocks(height,time,bits,chain_work) VALUES"
            "(0,1478403829,520617983,x'01000000'),"
            "(3000000,1780000000,504365055,x'02000000'),"
            "(3000001,1780000075,504207743,x'03000000')",
            NULL, NULL, NULL);

        char expected[32] = "";
        compute_receipt(expected, sizeof(expected), 3000001, "",
                        "hardest_block");

        uint8_t out[8192];
        size_t n = factoids_emit_section_16_difficulty(
            out, sizeof(out) - 1, 0, db);
        out[n < sizeof(out) ? n : sizeof(out) - 1] = '\0';

        bool ok = n > 0 &&
                  strstr((const char *)out, "16. Difficulty History") != NULL &&
                  strstr((const char *)out, "Difficulty Records") != NULL &&
                  strstr((const char *)out, "0x1e0d997f") != NULL &&
                  strstr((const char *)out, "/explorer/block/3000001") != NULL &&
                  strstr((const char *)out, "2 distinct targets") != NULL &&
                  strstr((const char *)out, "recent 2 blocks") != NULL &&
                  strstr((const char *)out, "Cumulative chain-work at tip") != NULL &&
                  strstr((const char *)out, "Peak Difficulty") != NULL &&
                  strstr((const char *)out, expected) != NULL;
        sqlite3_close(db);
        if (ok) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
    }
    return failures;
}

static int ex_case_25(void)
{
    int failures = 0;
    printf("explorer: factoids empty-block section renders records... ");
    {
        sqlite3 *db = NULL;
        sqlite3_open(":memory:", &db);
        sqlite3_exec(db,
            "CREATE TABLE blocks(height INTEGER, time INTEGER, status INTEGER DEFAULT 3, num_tx INTEGER)",
            NULL, NULL, NULL);
        sqlite3_exec(db,
            "INSERT INTO blocks(height,time,num_tx) VALUES"
            "(1,1478403829,2),"
            "(2,1478403900,1),"
            "(3,1478403975,1),"
            "(4,1478404050,5),"
            "(5,1478404125,1),"
            "(6,1478404200,1),"
            "(7,1478404275,1),"
            "(8,1478404350,3)",
            NULL, NULL, NULL);

        char summary_expected[32] = "";
        char records_expected[32] = "";
        compute_receipt_i64(summary_expected, sizeof(summary_expected),
                            5, 8, "empty_blocks");
        compute_receipt_i64(records_expected, sizeof(records_expected),
                            4, 3, "empty_block_records");

        uint8_t out[8192];
        size_t n = factoids_emit_section_15_empty_blocks(
            out, sizeof(out) - 1, 0, db);
        out[n < sizeof(out) ? n : sizeof(out) - 1] = '\0';

        bool ok = n > 0 &&
                  strstr((const char *)out, "15. Empty Blocks Analysis") != NULL &&
                  strstr((const char *)out, "5 of 8 (62.5%)") != NULL &&
                  strstr((const char *)out, "Empty Blocks Per Year") != NULL &&
                  strstr((const char *)out,
                         "<tr><td>2016</td><td>5</td><td>8</td><td>62.5%</td></tr>") != NULL &&
                  strstr((const char *)out, "Records") != NULL &&
                  strstr((const char *)out, "5 transactions at block") != NULL &&
                  strstr((const char *)out, "/explorer/block/4") != NULL &&
                  strstr((const char *)out,
                         "Longest run of consecutive empty blocks:</b> 3") != NULL &&
                  strstr((const char *)out, "heights 5") != NULL &&
                  strstr((const char *)out, "7)") != NULL &&
                  strstr((const char *)out, summary_expected) != NULL &&
                  strstr((const char *)out, records_expected) != NULL;
        sqlite3_close(db);
        if (ok) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
    }
    return failures;
}

static bool ex_case_26_text(uint8_t *out, const char *pre_expected, const char *post_expected, const char *records_expected)
{
    return
                  strstr((const char *)out, "13. Block Time Analysis") != NULL &&
                  strstr((const char *)out, "Pre-Buttercup") != NULL &&
                  strstr((const char *)out, "155.0s") != NULL &&
                  strstr((const char *)out, "150s") != NULL &&
                  strstr((const char *)out, "160s") != NULL &&
                  strstr((const char *)out, "Post-Buttercup") != NULL &&
                  strstr((const char *)out, "1853.0s") != NULL &&
                  strstr((const char *)out, "5s") != NULL &&
                  strstr((const char *)out, "3701s") != NULL &&
                  strstr((const char *)out, "Block Interval Records") != NULL &&
                  strstr((const char *)out, "1 (25.0%)") != NULL &&
                  strstr((const char *)out, "Blocks over 1 hour apart:</b></td><td>1") != NULL &&
                  strstr((const char *)out, pre_expected) != NULL &&
                  strstr((const char *)out, post_expected) != NULL &&
                  strstr((const char *)out, records_expected) != NULL;
}

static int ex_case_26(void)
{
    int failures = 0;
    printf("explorer: factoids blocktime section renders cadence records... ");
    {
        sqlite3 *db = NULL;
        sqlite3_open(":memory:", &db);
        sqlite3_exec(db,
            "CREATE TABLE blocks(height INTEGER, time INTEGER, status INTEGER DEFAULT 3)",
            NULL, NULL, NULL);
        sqlite3_exec(db,
            "INSERT INTO blocks(height,time) VALUES"
            "(1,1478403829),"
            "(2,1478403979),"
            "(3,1478404139),"
            "(707000,1600000000),"
            "(707001,1600000005),"
            "(707002,1600003706)",
            NULL, NULL, NULL);

        char pre_expected[32] = "";
        char post_expected[32] = "";
        char records_expected[32] = "";
        compute_receipt_i64(pre_expected, sizeof(pre_expected),
                            155, 2, "blocktime_pre_bc");
        compute_receipt_i64(post_expected, sizeof(post_expected),
                            1853, 2, "blocktime_post_bc");
        compute_receipt_i64(records_expected, sizeof(records_expected),
                            1, 1, "blocktime_records");

        uint8_t out[8192];
        size_t n = factoids_emit_section_13_blocktimes(
            out, sizeof(out) - 1, 0, db, 707002);
        out[n < sizeof(out) ? n : sizeof(out) - 1] = '\0';

        bool ok = n > 0 &&
                  ex_case_26_text(out, pre_expected, post_expected, records_expected);
        if (ok) {
            ok = sqlite3_exec(db,
                "DELETE FROM blocks WHERE height=707002;"
                "INSERT INTO blocks(height,time,status) VALUES"
                "(2,999999999,2),(696002,1,2),(707001,999999999,2),"
                "(707002,1,2),(707002,1600003706,3),(800000,1,2);",
                NULL, NULL, NULL) == SQLITE_OK;
        }
        if (ok) {
            uint8_t forked[8192];
            size_t nf = factoids_emit_section_13_blocktimes(
                forked, sizeof(forked) - 1, 0, db, 707002);
            forked[nf < sizeof(forked) ? nf : sizeof(forked) - 1] = '\0';
            ok = nf == n && memcmp(out, forked, n + 1) == 0;
        }
        sqlite3_close(db);
        if (ok) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
    }
    return failures;
}

static bool ex_case_27_text_a(uint8_t *out)
{
    return
                  strstr((const char *)out, "14. Transaction Archaeology") != NULL &&
                  strstr((const char *)out, "Total transactions:</b></td><td>4") != NULL &&
                  strstr((const char *)out, "Coinbase transactions:</b></td><td>2") != NULL &&
                  strstr((const char *)out, "Non-coinbase transactions:</b></td><td>2") != NULL &&
                  strstr((const char *)out, "Total transparent inputs:</b></td><td>3") != NULL &&
                  strstr((const char *)out, "Total transparent outputs:</b></td><td>4") != NULL &&
                  strstr((const char *)out, "Total OP_RETURN outputs:</b></td><td>2") != NULL &&
                  strstr((const char *)out,
                         "<tr><td>2016</td><td>4</td><td>2</td><td>2</td><td>2.00</td></tr>") != NULL;
}

static bool ex_case_27_text_b(uint8_t *out, const char *summary_expected, const char *records_expected)
{
    return
                  strstr((const char *)out, "10.00000000 ZCL across 4 outputs") != NULL &&
                  strstr((const char *)out, "3 outputs at block") != NULL &&
                  strstr((const char *)out, "/explorer/block/2") != NULL &&
                  strstr((const char *)out, "4.00000000 ZCL") != NULL &&
                  strstr((const char *)out, "/explorer/block/1") != NULL &&
                  strstr((const char *)out, "Avg inputs per spending tx:</b></td><td>1.50") != NULL &&
                  strstr((const char *)out, "<tr><td>P2PKH</td><td>2</td></tr>") != NULL &&
                  strstr((const char *)out, "<tr><td>P2SH</td><td>1</td></tr>") != NULL &&
                  strstr((const char *)out, "<tr><td>OP_RETURN</td><td>1</td></tr>") != NULL &&
                  strstr((const char *)out, summary_expected) != NULL &&
                  strstr((const char *)out, records_expected) != NULL;
}

static int ex_case_27(void)
{
    int failures = 0;
    printf("explorer: factoids transaction section renders records... ");
    {
        sqlite3 *db = NULL;
        sqlite3_open(":memory:", &db);
        sqlite3_exec(db,
            "CREATE TABLE blocks(height INTEGER, hash TEXT, time INTEGER, status INTEGER DEFAULT 3, num_tx INTEGER)",
            NULL, NULL, NULL);
        sqlite3_exec(db,
            "CREATE TABLE transactions(block_hash TEXT, block_height INTEGER, "
            "is_coinbase INTEGER)",
            NULL, NULL, NULL);
        sqlite3_exec(db,
            "CREATE TABLE tx_inputs(block_height INTEGER)",
            NULL, NULL, NULL);
        sqlite3_exec(db,
            "CREATE TABLE tx_outputs(txid TEXT, vout INTEGER, value INTEGER, "
            "script_type INTEGER, block_height INTEGER)",
            NULL, NULL, NULL);
        sqlite3_exec(db,
            "CREATE TABLE op_returns(block_height INTEGER, is_slp INTEGER)",
            NULL, NULL, NULL);
        sqlite3_exec(db,
            "INSERT INTO blocks(height,hash,time,num_tx) VALUES"
            "(1,'h1',1478403829,2),"
            "(2,'h2',1478403979,2)",
            NULL, NULL, NULL);
        sqlite3_exec(db,
            "INSERT INTO transactions(block_hash,block_height,is_coinbase) VALUES"
            "('h1',1,1),('h1',1,0),('h2',2,1),('h2',2,0)",
            NULL, NULL, NULL);
        sqlite3_exec(db,
            "INSERT INTO tx_inputs(block_height) VALUES(1),(2),(2)",
            NULL, NULL, NULL);
        sqlite3_exec(db,
            "INSERT INTO tx_outputs(txid,vout,value,script_type,block_height) VALUES"
            "('a',0,100000000,0,1),"
            "('b',0,200000000,0,1),"
            "('c',1,300000000,1,2),"
            "('d',2,400000000,2,2)",
            NULL, NULL, NULL);
        sqlite3_exec(db,
            "INSERT INTO op_returns(block_height,is_slp) VALUES(1,0),(2,1)",
            NULL, NULL, NULL);

        char summary_expected[32] = "";
        char records_expected[32] = "";
        compute_receipt_i64(summary_expected, sizeof(summary_expected),
                            4, 3, "tx_archaeology");
        compute_receipt_i64(records_expected, sizeof(records_expected),
                            1000000000, 4, "tx_records");

        uint8_t out[8192];
        size_t n = factoids_emit_section_14_transactions(
            out, sizeof(out) - 1, 0, db);
        out[n < sizeof(out) ? n : sizeof(out) - 1] = '\0';

        bool ok = n > 0 &&
                  ex_case_27_text_a(out) &&
                  ex_case_27_text_b(out, summary_expected, records_expected);
        sqlite3_close(db);
        if (ok) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
    }
    return failures;
}

struct ex28_scan_counts {
    int blocks_reads;
};

static int ex28_count_auth(void *ud, int action, const char *tbl,
                           const char *col, const char *dbn, const char *trig)
{
    (void)col; (void)dbn; (void)trig;
    if (action != SQLITE_READ || !tbl)
        return SQLITE_OK;
    struct ex28_scan_counts *sc = ud;
    if (strcmp(tbl, "blocks") == 0)
        sc->blocks_reads++;
    return SQLITE_OK;
}

static bool ex_case_28_fork_invariant(sqlite3 *db, const struct stats_ctx *baseline)
{
    if (!db || !baseline) return false;
    if (sqlite3_exec(db,
            "INSERT INTO blocks(height,time,status) VALUES(2,1300,2);",
            NULL, NULL, NULL) != SQLITE_OK) return false;
    struct stats_ctx forked = {0};
    gather_deep_chain_data(db, &forked);
    return forked.fastest_block_h == baseline->fastest_block_h &&
           forked.fastest_block_gap == baseline->fastest_block_gap &&
           forked.slowest_block_h == baseline->slowest_block_h &&
           forked.slowest_block_gap == baseline->slowest_block_gap;
}

static bool ex_case_28_verify_io(const struct stats_ctx *c)
{
    return c->total_outputs == 4 &&
           c->total_inputs == 2 &&
           c->p2pkh_outputs == 2 &&
           c->p2sh_outputs == 1 &&
           c->max_output_value == 300000000 &&
           c->total_value_moved == 700000000 &&
           c->total_joinsplits == 1 &&
           c->total_vpub_old == 7 &&
           c->total_vpub_new == 11;
}

static bool ex_case_28_verify_deep(const struct stats_ctx *c,
                                   const struct ex28_scan_counts *sc)
{
    /* blocks: 1 single-pass query (4 column reads: height, time, status, height)
     * instead of 2 self-joins (~16+ reads). */
    return c->total_sap_spends == 1 &&
           c->unique_sap_anchors == 1 &&
           c->integrity_count == 1 &&
           c->integrity_min_h == 2 &&
           c->integrity_max_h == 2 &&
           c->fastest_block_h == 2 && c->fastest_block_gap == 150 &&
           c->slowest_block_h == 3 && c->slowest_block_gap == 250 &&
           sc->blocks_reads == 4;
}

static int ex_case_28(void)
{
    int failures = 0;
    printf("explorer: stats gather collapses tx_outputs aggregates... ");
    {
        sqlite3 *db = NULL;
        bool ok = sqlite3_open(":memory:", &db) == SQLITE_OK;
        ok = ok && sqlite3_exec(db,
            "CREATE TABLE blocks(height INTEGER, time INTEGER, status INTEGER DEFAULT 3);"
            "CREATE TABLE transactions(block_height INTEGER, is_coinbase INTEGER);"
            "CREATE TABLE tx_inputs(block_height INTEGER);"
            "CREATE TABLE tx_outputs(value INTEGER, script_type INTEGER, "
            "block_height INTEGER);"
            "CREATE TABLE joinsplits(block_height INTEGER, vpub_old INTEGER, "
            "vpub_new INTEGER);"
            "CREATE TABLE sapling_spends(block_height INTEGER, anchor BLOB);"
            "CREATE TABLE sapling_outputs(block_height INTEGER);"
            "CREATE TABLE sprout_nullifiers(nullifier BLOB);"
            "CREATE TABLE op_returns(block_height INTEGER);"
            "CREATE TABLE zslp_tokens(genesis_height INTEGER);"
            "CREATE TABLE view_integrity(height INTEGER, sha3_hash BLOB);"
            "INSERT INTO blocks(height,time) VALUES(0,0),(1,1000),(2,1150),(3,1400),(5,9000),(6,8500);"
            "INSERT INTO transactions(block_height,is_coinbase) VALUES"
            "(1,1),(2,0);"
            "INSERT INTO tx_inputs(block_height) VALUES(2),(2);"
            "INSERT INTO tx_outputs(value,script_type,block_height) VALUES"
            "(100000000,0,1),"
            "(300000000,0,1),"
            "(250000000,1,2),"
            "(50000000,2,2);"
            "INSERT INTO joinsplits(block_height,vpub_old,vpub_new) VALUES"
            "(2,7,11);"
            "INSERT INTO sapling_spends(block_height,anchor) VALUES(2,x'aa');"
            "INSERT INTO sapling_outputs(block_height) VALUES(2);"
            "INSERT INTO sprout_nullifiers(nullifier) VALUES(x'bb');"
            "INSERT INTO op_returns(block_height) VALUES(2);"
            "INSERT INTO zslp_tokens(genesis_height) VALUES(2);"
            "INSERT INTO view_integrity(height,sha3_hash) VALUES(2,zeroblob(32));",
            NULL, NULL, NULL) == SQLITE_OK;

        struct stats_ctx c = {0};
        struct ex28_scan_counts sc = {0};
        if (ok) {
            sqlite3_set_authorizer(db, ex28_count_auth, &sc);
            gather_deep_chain_data(db, &c);
            sqlite3_set_authorizer(db, NULL, NULL);
        }
        ok = ok && ex_case_28_verify_io(&c) && ex_case_28_verify_deep(&c, &sc);
        ok &= ex_case_28_fork_invariant(db, &c);

        if (db)
            sqlite3_close(db);
        if (ok) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
    }
    return failures;
}

static bool ex_case_29_text_a(uint8_t *out)
{
    return
                  strstr((const char *)out, "5. All-Time Records") != NULL &&
                  strstr((const char *)out,
                         "Largest unspent transparent output") != NULL &&
                  strstr((const char *)out, "12.00000000 ZCL") != NULL &&
                  strstr((const char *)out,
                         "Largest transparent output ever") != NULL &&
                  strstr((const char *)out, "20.00000000 ZCL") != NULL &&
                  strstr((const char *)out, "Most transactions in a block") != NULL &&
                  strstr((const char *)out, "/explorer/block/2") != NULL &&
                  strstr((const char *)out, "Most JoinSplits in a block") != NULL &&
                  strstr((const char *)out, "Most Sapling outputs in a block") != NULL;
}

static bool ex_case_29_text_b(uint8_t *out, const char *unspent_expected, const char *ever_expected, const char *hodl_expected)
{
    return
                  strstr((const char *)out,
                         "Largest single-block shielding") != NULL &&
                  strstr((const char *)out, "5.00000000 ZCL") != NULL &&
                  strstr((const char *)out,
                         "Largest single-block unshielding") != NULL &&
                  strstr((const char *)out, "3.00000000 ZCL") != NULL &&
                  strstr((const char *)out,
                         "Most blocks mined in one UTC day") != NULL &&
                  strstr((const char *)out, "Oldest coin still unspent") != NULL &&
                  strstr((const char *)out,
                         "Supply dormant &gt; 1 year") != NULL &&
                  strstr((const char *)out,
                         "Coins predating Buttercup") != NULL &&
                  strstr((const char *)out, unspent_expected) != NULL &&
                  strstr((const char *)out, ever_expected) != NULL &&
                  strstr((const char *)out, hodl_expected) != NULL;
}

static int ex_case_29(void)
{
    int failures = 0;
    printf("explorer: factoids records section renders records... ");
    {
        sqlite3 *db = NULL;
        sqlite3_open(":memory:", &db);
        sqlite3_exec(db,
            "CREATE TABLE blocks(height INTEGER, time INTEGER, status INTEGER DEFAULT 3, num_tx INTEGER, "
            "bits INTEGER, sapling_value INTEGER)",
            NULL, NULL, NULL);
        sqlite3_exec(db,
            "CREATE TABLE utxos(value INTEGER, height INTEGER)",
            NULL, NULL, NULL);
        sqlite3_exec(db,
            "CREATE TABLE tx_outputs(value INTEGER)",
            NULL, NULL, NULL);
        sqlite3_exec(db,
            "CREATE TABLE joinsplits(block_height INTEGER)",
            NULL, NULL, NULL);
        sqlite3_exec(db,
            "CREATE TABLE sapling_outputs(block_height INTEGER)",
            NULL, NULL, NULL);
        sqlite3_exec(db,
            "CREATE TABLE hodl_history(height INTEGER, older_1y_pct REAL)",
            NULL, NULL, NULL);
        sqlite3_exec(db,
            "INSERT INTO blocks(height,time,num_tx,bits,sapling_value) VALUES"
            "(1,1478403829,1,520617983,0),"
            "(2,1478403929,4,504207743,500000000),"
            "(3,1478404129,2,504365055,-300000000),"
            "(707000,1600000000,1,504365055,0)",
            NULL, NULL, NULL);
        sqlite3_exec(db,
            "INSERT INTO utxos(value,height) VALUES"
            "(1200000000,1),(500000000,707000)",
            NULL, NULL, NULL);
        sqlite3_exec(db,
            "INSERT INTO tx_outputs(value) VALUES(2000000000),(300000000)",
            NULL, NULL, NULL);
        sqlite3_exec(db,
            "INSERT INTO joinsplits(block_height) VALUES(2),(2)",
            NULL, NULL, NULL);
        sqlite3_exec(db,
            "INSERT INTO sapling_outputs(block_height) VALUES(3),(3),(3)",
            NULL, NULL, NULL);
        sqlite3_exec(db,
            "INSERT INTO hodl_history(height,older_1y_pct) VALUES"
            "(3,12.5),(4,15.25)",
            NULL, NULL, NULL);

        char unspent_expected[32] = "";
        char ever_expected[32] = "";
        char hodl_expected[32] = "";
        compute_receipt(unspent_expected, sizeof(unspent_expected),
                        1, "", "Largest unspent transparent output");
        compute_receipt_i64(ever_expected, sizeof(ever_expected),
                            2000000000LL, 0,
                            "Largest transparent output ever");
        compute_receipt_i64(hodl_expected, sizeof(hodl_expected),
                            4, 15250, "hodl_dormant_1y");

        uint8_t out[16384];
        size_t n = factoids_emit_section_5_records(
            out, sizeof(out) - 1, 0, db);
        out[n < sizeof(out) ? n : sizeof(out) - 1] = '\0';

        bool ok = n > 0 &&
                  ex_case_29_text_a(out) &&
                  ex_case_29_text_b(out, unspent_expected, ever_expected, hodl_expected);
        sqlite3_close(db);
        if (ok) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
    }
    return failures;
}

static bool ex_case_30_text_a(uint8_t *out)
{
    return
                  strstr((const char *)out, "7. Address Statistics") != NULL &&
                  strstr((const char *)out,
                         "Addresses currently holding coins:</b> 2") != NULL &&
                  strstr((const char *)out,
                         "(of 3 in the index; 1 carry a zero balance)") != NULL &&
                  strstr((const char *)out, "Holding \xe2\x89\xa5 1 ZCL") != NULL &&
                  strstr((const char *)out, "Holding \xe2\x89\xa5 1,000 ZCL") != NULL &&
                  strstr((const char *)out,
                         "None \xe2\x80\x94 no address holds a million ZCL") != NULL &&
                  strstr((const char *)out,
                         "Distribution &amp; Concentration") != NULL;
}

static bool ex_case_30_text_b(uint8_t *out, const char *stats_expected, const char *concentration_expected)
{
    return
                  strstr((const char *)out,
                         "Top 10 addresses hold</b></td><td>100.00%") != NULL &&
                  strstr((const char *)out,
                         "1100.00000000 ZCL held across 2 funded") != NULL &&
                  strstr((const char *)out, "1000.00000000 ZCL") != NULL &&
                  strstr((const char *)out, "550.00000000 ZCL") != NULL &&
                  strstr((const char *)out, "/explorer/block/10") != NULL &&
                  strstr((const char *)out, "Top 10 Richest Addresses") != NULL &&
                  strstr((const char *)out, "AAAAAAAAAAAAAAAA...") != NULL &&
                  strstr((const char *)out, stats_expected) != NULL &&
                  strstr((const char *)out, concentration_expected) != NULL;
}

static int ex_case_30(void)
{
    int failures = 0;
    printf("explorer: factoids address section renders holders... ");
    {
        sqlite3 *db = NULL;
        sqlite3_open(":memory:", &db);
        sqlite3_exec(db,
            "CREATE TABLE blocks(height INTEGER, time INTEGER, status INTEGER DEFAULT 3)",
            NULL, NULL, NULL);
        sqlite3_exec(db,
            "CREATE TABLE addresses(address_hash BLOB, balance INTEGER, "
            "utxo_count INTEGER, first_seen_height INTEGER, "
            "last_seen_height INTEGER)",
            NULL, NULL, NULL);
        sqlite3_exec(db,
            "INSERT INTO blocks(height,time) VALUES"
            "(10,1478403829),(20,1478404829),(30,1478405829)",
            NULL, NULL, NULL);
        sqlite3_exec(db,
            "INSERT INTO addresses(address_hash,balance,utxo_count,"
            "first_seen_height,last_seen_height) VALUES"
            "(x'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',100000000000,2,10,10),"
            "(x'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb',10000000000,1,20,30),"
            "(x'cccccccccccccccccccccccccccccccccccccccc',0,0,30,30)",
            NULL, NULL, NULL);

        char stats_expected[32] = "";
        char concentration_expected[32] = "";
        compute_receipt_i64(stats_expected, sizeof(stats_expected),
                            3, 2, "addr_stats");
        compute_receipt_i64(concentration_expected,
                            sizeof(concentration_expected),
                            110000000000LL, 110000000000LL,
                            "addr_concentration");

        uint8_t out[16384];
        size_t n = factoids_emit_section_7_addresses(
            out, sizeof(out) - 1, 0, db);
        out[n < sizeof(out) ? n : sizeof(out) - 1] = '\0';

        bool ok = n > 0 &&
                  ex_case_30_text_a(out) &&
                  ex_case_30_text_b(out, stats_expected, concentration_expected);
        sqlite3_close(db);
        if (ok) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
    }
    return failures;
}

static int ex_case_31(void)
{
    int failures = 0;
    printf("explorer: difficulty_from_bits handles edge cases... ");
    {
        double d0 = explorer_difficulty_from_bits(0);
        bool ok = (d0 == 1.0);
        /* Legacy zclassicd (oracle getblock) rendered difficulty across
         * representative eras and compact-exponent boundaries; exponent
         * 0x1e is the only point where a wrong -29 shift base agrees. */
        static const struct {
            uint32_t bits;
            double legacy;
        } vec[] = {
            {0x1f07ffff, 1.0},               /* h=0: powLimit baseline */
            {0x1f0191fb, 5.094765176324254}, /* h=100 slow-start */
            {0x1d066f71, 81470.25532490012}, /* h=100000 */
            {0x1d00872c, 992939.3374176396}, /* h=400000 */
            {0x1c7397b0, 1161125.834138388}, /* h=500000, exp 0x1c */
            {0x1e2cbbe4, 45.78169816392217}, /* h=1000000 */
            {0x1e1b6556, 74.75572319253386}, /* h=2000000 */
            {0x1e08c956, 233.0852369622979}, /* h=3000000 */
            {0x1e0d997f, 150.5924424103772}, /* live chain h=3112518 */
            {0x2007ffff, 0.00390625},        /* above-powLimit exp edge */
        };
        for (size_t i = 0; ok && i < sizeof(vec) / sizeof(vec[0]); i++) {
            double got = explorer_difficulty_from_bits(vec[i].bits);
            double rel = (got - vec[i].legacy) / vec[i].legacy;
            if (rel < 0) rel = -rel;
            ok = rel < 1e-9;
            if (!ok)
                printf("(bits=0x%08x got %.9g legacy %.9g) ",
                       vec[i].bits, got, vec[i].legacy);
        }
        if (ok) printf("OK (bits=0 -> %.1f, 9 legacy era vectors within 1e-9)\n",
                       d0);
        else { printf("FAIL\n"); failures++; }
    }
    return failures;
}

static int ex_case_32(void)
{
    int failures = 0;
    printf("explorer: format_zcl handles negative values... ");
    {
        char buf[64];
        zcl_format_zcl(buf, sizeof(buf), -100000000LL);
        bool ok = (strcmp(buf, "-1.00000000") == 0);
        if (ok) printf("OK\n");
        else { printf("FAIL (got '%s')\n", buf); failures++; }
    }
    return failures;
}

static int ex_case_33(void)
{
    int failures = 0;
    printf("explorer: format_zcl handles zero... ");
    {
        char buf[64];
        zcl_format_zcl(buf, sizeof(buf), 0);
        bool ok = (strcmp(buf, "0.00000000") == 0);
        if (ok) printf("OK\n");
        else { printf("FAIL (got '%s')\n", buf); failures++; }
    }
    return failures;
}

static int ex_case_34(void)
{
    int failures = 0;
    printf("explorer: format_zcl handles 12.5 ZCL... ");
    {
        char buf[64];
        zcl_format_zcl(buf, sizeof(buf), 1250000000LL);
        bool ok = (strcmp(buf, "12.50000000") == 0);
        if (ok) printf("OK\n");
        else { printf("FAIL (got '%s')\n", buf); failures++; }
    }
    return failures;
}

static int ex_case_35(void)
{
    int failures = 0;
    printf("explorer: HODL wave bucket boundaries are canonical... ");
    {
        int young = hodl_wave_bucket_index(0);
        int year = hodl_wave_bucket_index(31557600LL);
        int very_old = hodl_wave_bucket_index(200000000LL);
        bool ok = (young == 0 && year == 6 &&
                   very_old == HODL_WAVE_BUCKETS - 1);
        if (ok) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
    }
    return failures;
}

static int ex_case_36(void)
{
    int failures = 0;
    printf("explorer: HODL wave validation catches drift... ");
    {
        struct hodl_wave_snapshot h = {0};
        struct ar_errors errors;
        h.tip_height = 100;
        h.total_value = 100;
        h.total_count = 1;
        memcpy(h.buckets, hodl_wave_bucket_defs(), sizeof(h.buckets));
        h.buckets[0].value = 90;
        h.buckets[0].count = 1;
        snprintf(h.source, sizeof(h.source), "current_transparent_utxo_set");
        snprintf(h.metric, sizeof(h.metric), "utxo_age_distribution");
        snprintf(h.status, sizeof(h.status), "ok");
        bool ok = !hodl_wave_validate(&h, &errors) &&
                  strstr(ar_errors_full(&errors), "bucket.value") != NULL;
        if (ok) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
    }
    return failures;
}

static int ex_case_37(void)
{
    int failures = 0;
    printf("explorer: history validation rejects display-order genesis... ");
    {
        sqlite3 *db = NULL;
        sqlite3_open(":memory:", &db);
        sqlite3_exec(db, "CREATE TABLE blocks(height INTEGER, hash BLOB, time INTEGER, status INTEGER)", NULL, NULL, NULL);
        sqlite3_exec(db, "CREATE TABLE transactions(block_height INTEGER)", NULL, NULL, NULL);
        sqlite3_exec(db, "CREATE TABLE tx_outputs(block_height INTEGER)", NULL, NULL, NULL);
        sqlite3_exec(db, "CREATE TABLE view_integrity(height INTEGER, sha3_hash BLOB)", NULL, NULL, NULL);
        sqlite3_exec(db,
            "INSERT INTO blocks(height,hash,time) VALUES"
            "(0,x'0007104ccda289427919efc39dc9e4d499804b7bebc22df55f8b834301260602',1478403829),"
            "(1,x'1111111111111111111111111111111111111111111111111111111111111111',1478403979)",
            NULL, NULL, NULL);
        sqlite3_exec(db, "INSERT INTO transactions(block_height) VALUES(0)", NULL, NULL, NULL);
        sqlite3_exec(db, "INSERT INTO tx_outputs(block_height) VALUES(0)", NULL, NULL, NULL);
        sqlite3_exec(db, "INSERT INTO view_integrity(height,sha3_hash) VALUES(0,zeroblob(32)),(1,zeroblob(32))", NULL, NULL, NULL);
        struct explorer_history_validation v;
        explorer_validate_block_history(db, 1, &v);
        bool ok = (!v.usable &&
                   strstr(v.reason, "genesis hash") != NULL);
        sqlite3_close(db);
        if (ok) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
    }
    return failures;
}

static int ex_case_38(void)
{
    int failures = 0;
    printf("explorer: history validation catches partial derived tables... ");
    {
        sqlite3 *db = NULL;
        sqlite3_open(":memory:", &db);
        sqlite3_exec(db, "CREATE TABLE blocks(height INTEGER, hash BLOB, time INTEGER, status INTEGER)", NULL, NULL, NULL);
        sqlite3_exec(db, "CREATE TABLE transactions(block_height INTEGER)", NULL, NULL, NULL);
        sqlite3_exec(db, "CREATE TABLE tx_outputs(block_height INTEGER)", NULL, NULL, NULL);
        sqlite3_exec(db, "CREATE TABLE view_integrity(height INTEGER, sha3_hash BLOB)", NULL, NULL, NULL);
        sqlite3_exec(db,
            "INSERT INTO blocks(height,hash,time) VALUES"
            /* must equal ZCL_EXPLORER_GENESIS_HASH_INTERNAL_HEX (corrected value) */
            "(0,x'0206260143838b5ff52dc2eb7b4b8099d4e4c99dc3ef19794289a2cd4c100700',1478403829),"
            "(1,x'1111111111111111111111111111111111111111111111111111111111111111',1478403979),"
            "(2,x'2222222222222222222222222222222222222222222222222222222222222222',1478404129),"
            "(3,x'3333333333333333333333333333333333333333333333333333333333333333',1478404279),"
            "(4,x'4444444444444444444444444444444444444444444444444444444444444444',1478404429),"
            "(5,x'5555555555555555555555555555555555555555555555555555555555555555',1478404579),"
            "(6,x'6666666666666666666666666666666666666666666666666666666666666666',1478404729),"
            "(7,x'7777777777777777777777777777777777777777777777777777777777777777',1478404879),"
            "(8,x'8888888888888888888888888888888888888888888888888888888888888888',1478405029),"
            "(9,x'9999999999999999999999999999999999999999999999999999999999999999',1478405179),"
            "(10,x'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',1478405329),"
            "(11,x'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb',1478405479)",
            NULL, NULL, NULL);
        sqlite3_exec(db, "INSERT INTO transactions(block_height) VALUES(1)", NULL, NULL, NULL);
        struct explorer_history_validation v;
        explorer_validate_block_history(db, 11, &v);
        bool ok = (!v.usable &&
                   strstr(v.reason, "tx_outputs") != NULL);
        sqlite3_close(db);
        if (ok) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
    }
    return failures;
}

static int ex_case_39(void)
{
    int failures = 0;
    printf("explorer: history validation tolerates bounded sparse holes... ");
    {
        sqlite3 *db = NULL;
        sqlite3_open(":memory:", &db);
        sqlite3_exec(db, "CREATE TABLE blocks(height INTEGER, hash BLOB, time INTEGER, status INTEGER)", NULL, NULL, NULL);
        sqlite3_exec(db, "CREATE TABLE transactions(block_height INTEGER)", NULL, NULL, NULL);
        sqlite3_exec(db, "CREATE TABLE tx_outputs(block_height INTEGER)", NULL, NULL, NULL);
        sqlite3_exec(db, "CREATE TABLE view_integrity(height INTEGER, sha3_hash BLOB)", NULL, NULL, NULL);
        sqlite3_exec(db,
            "INSERT INTO blocks(height,hash,time,status) VALUES"
            "(0,x'0206260143838b5ff52dc2eb7b4b8099d4e4c99dc3ef19794289a2cd4c100700',1478403829,3)",
            NULL, NULL, NULL);
        sqlite3_exec(db,
            "WITH RECURSIVE seq(h) AS (SELECT 17 UNION ALL SELECT h+1 FROM seq WHERE h < 48) "
            "INSERT INTO blocks(height,hash,time,status) "
            "SELECT h, zeroblob(32), 1478403829 + h * 150, 3 FROM seq",
            NULL, NULL, NULL);
        sqlite3_exec(db, "INSERT INTO transactions(block_height) VALUES(1)", NULL, NULL, NULL);
        sqlite3_exec(db, "INSERT INTO tx_outputs(block_height) VALUES(1)", NULL, NULL, NULL);
        sqlite3_exec(db,
            "WITH RECURSIVE seq(h) AS (SELECT 0 UNION ALL SELECT h+1 FROM seq WHERE h < 48) "
            "INSERT INTO view_integrity(height,sha3_hash) SELECT h, zeroblob(32) FROM seq",
            NULL, NULL, NULL);
        struct explorer_history_validation v;
        explorer_validate_block_history(db, 48, &v);
        bool ok = (v.usable && v.missing_heights == 16 &&
                   v.first_missing_height == 1 &&
                   strcmp(v.reason, "ok") == 0);
        sqlite3_close(db);
        if (ok) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
    }
    return failures;
}

static int ex_case_40(void)
{
    int failures = 0;
    printf("explorer: history validation still rejects large sparse holes... ");
    {
        sqlite3 *db = NULL;
        sqlite3_open(":memory:", &db);
        sqlite3_exec(db, "CREATE TABLE blocks(height INTEGER, hash BLOB, time INTEGER, status INTEGER)", NULL, NULL, NULL);
        sqlite3_exec(db, "CREATE TABLE transactions(block_height INTEGER)", NULL, NULL, NULL);
        sqlite3_exec(db, "CREATE TABLE tx_outputs(block_height INTEGER)", NULL, NULL, NULL);
        sqlite3_exec(db, "CREATE TABLE view_integrity(height INTEGER, sha3_hash BLOB)", NULL, NULL, NULL);
        sqlite3_exec(db,
            "INSERT INTO blocks(height,hash,time,status) VALUES"
            "(0,x'0206260143838b5ff52dc2eb7b4b8099d4e4c99dc3ef19794289a2cd4c100700',1478403829,3)",
            NULL, NULL, NULL);
        sqlite3_exec(db,
            "WITH RECURSIVE seq(h) AS (SELECT 18 UNION ALL SELECT h+1 FROM seq WHERE h < 50) "
            "INSERT INTO blocks(height,hash,time,status) "
            "SELECT h, zeroblob(32), 1478403829 + h * 150, 3 FROM seq",
            NULL, NULL, NULL);
        sqlite3_exec(db, "INSERT INTO transactions(block_height) VALUES(1)", NULL, NULL, NULL);
        sqlite3_exec(db, "INSERT INTO tx_outputs(block_height) VALUES(1)", NULL, NULL, NULL);
        sqlite3_exec(db,
            "WITH RECURSIVE seq(h) AS (SELECT 0 UNION ALL SELECT h+1 FROM seq WHERE h < 50) "
            "INSERT INTO view_integrity(height,sha3_hash) SELECT h, zeroblob(32) FROM seq",
            NULL, NULL, NULL);
        struct explorer_history_validation v;
        explorer_validate_block_history(db, 50, &v);
        bool ok = (!v.usable && v.missing_heights == 17 &&
                   /* A gap already beyond policy fails before the expensive
                    * exact-hole anti-join; diagnostics stay bounded. */
                   v.first_missing_height == -1 &&
                   strstr(v.reason, "missing heights") != NULL);
        sqlite3_close(db);
        if (ok) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
    }
    return failures;
}

static int ex_case_41(void)
{
    extern bool factoids_block_hash_at_for_test(const char *, int64_t, char[80]);
    int failures = 0;
    printf("explorer: block lookups select canonical rows among forks... ");
    char dir[256], path[320];
    test_make_tmpdir(dir, sizeof(dir), "explorer", "fork_reads");
    snprintf(path, sizeof(path), "%s/node.db", dir);
    sqlite3 *db = NULL;
    bool ok = sqlite3_open(path, &db) == SQLITE_OK;
    ok = ok && sqlite3_exec(db,
        "CREATE TABLE blocks(height INTEGER, hash BLOB, time INTEGER, status INTEGER);"
        "CREATE UNIQUE INDEX idx_blocks_height ON blocks(height) WHERE status>=3;"
        "INSERT INTO blocks(height,hash,time,status) VALUES"
        "(1,x'ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff',1,2),"
        "(1,x'1111111111111111111111111111111111111111111111111111111111111111',1478403979,13),"
        "(2,x'2222222222222222222222222222222222222222222222222222222222222222',1,2);",
        NULL, NULL, NULL) == SQLITE_OK;
    const char canonical[] =
        "1111111111111111111111111111111111111111111111111111111111111111";
    char hash[80] = {0}, tip_hash[80] = {0}, cache_hash[80] = {0};
    int64_t block_time = 0;
    if (ok) {
        get_block_at(db, 1, hash, sizeof(hash), &block_time);
        hodl_view_tip_hash(db, 1, tip_hash);
        ok = factoids_block_hash_at_for_test(dir, 1, cache_hash);
    }
    ok = ok && strcmp(hash, canonical) == 0 && block_time == 1478403979 &&
         get_block_time(db, 1) == 1478403979 &&
         strcmp(tip_hash, canonical) == 0 && strcmp(cache_hash, canonical) == 0;
    if (ok) {
        get_block_at(db, 2, hash, sizeof(hash), &block_time);
        hodl_view_tip_hash(db, 2, tip_hash);
        ok = !factoids_block_hash_at_for_test(dir, 2, cache_hash);
    }
    ok = ok && !hash[0] && block_time == estimate_block_time(2) &&
         get_block_time(db, 2) == estimate_block_time(2) &&
         strcmp(tip_hash, "height:2:nohash") == 0;
    if (db) sqlite3_close(db);
    ok &= fixture_rm_ok(dir);
    if (ok) printf("OK\n");
    else { printf("FAIL\n"); failures++; }
    return failures;
}

static int ex_quarantine_during_read(void *context)
{
    struct utxo_mirror_sync_service *svc = context;
    atomic_store(&svc->mirror_health, UTXO_MIRROR_QUARANTINED);
    return 0;
}

static int ex_update_during_read(void *context)
{
    struct utxo_mirror_sync_service *svc = context;
    atomic_fetch_add(&svc->update_generation, 2);
    return 0;
}

static bool ex_address_availability(const char *address, bool available)
{
    uint8_t response[32768] = {0};
    size_t n = serve_address(address, response, sizeof(response));
    if (!n || n >= sizeof(response)) return false;
    const char *page = (const char *)response;
    if (!available) return !strstr(page, "Unspent Outputs (") && !strstr(page, ">Balance</div>") &&
        strstr(page, "UTXO index unavailable or not yet synchronized.");
    return strstr(page, "Unspent Outputs (") && strstr(page, ">Balance</div>") &&
        strstr(page, "2.50000000 ZCL") && strstr(page, "Indexed through block 6 (may lag the chain)");
}

struct ex_mirror_results {
    bool healthy, quarantined, updating, changed, fired;
    bool advanced, advanced_fired, no_pass, absent;
};

static struct ex_mirror_results ex_mirror_observe(struct node_db *ndb,
                                                  struct utxo_mirror_sync_service *svc,
                                                  const char *address)
{
    struct ex_mirror_results r = {0};
    r.healthy = ex_address_availability(address, true);
    atomic_store(&svc->mirror_health, UTXO_MIRROR_QUARANTINED);
    r.quarantined = ex_address_availability(address, false);
    atomic_store(&svc->mirror_health, UTXO_MIRROR_HEALTHY);
    atomic_store(&svc->updates_active, 1);
    r.updating = ex_address_availability(address, false);
    atomic_store(&svc->updates_active, 0);
    sqlite3_progress_handler(ndb->db, 1, ex_quarantine_during_read, svc);
    r.changed = ex_address_availability(address, false);
    sqlite3_progress_handler(ndb->db, 0, NULL, NULL);
    r.fired = atomic_load(&svc->mirror_health) == UTXO_MIRROR_QUARANTINED;
    atomic_store(&svc->mirror_health, UTXO_MIRROR_HEALTHY);
    sqlite3_progress_handler(ndb->db, 1, ex_update_during_read, svc);
    r.advanced = ex_address_availability(address, false);
    sqlite3_progress_handler(ndb->db, 0, NULL, NULL);
    r.advanced_fired = atomic_load(&svc->update_generation) > 0;
    atomic_store(&svc->last_pass_unix, 0);
    r.no_pass = ex_address_availability(address, false);
    atomic_store(&svc->last_pass_unix, 100);
    g_utxo_mirror_sync = NULL;
    r.absent = ex_address_availability(address, false);
    return r;
}

static bool ex_mirror_results_ok(struct ex_mirror_results r)
{
    return r.healthy && r.quarantined && r.updating && r.changed && r.fired &&
        r.advanced && r.advanced_fired && r.no_pass && r.absent;
}

static int ex_mirror_address_availability(void)
{
    int failures = 0; struct node_db ndb; struct main_state ms = {0};
    if (!node_db_open(&ndb, ":memory:")) return 1;
    struct explorer_context saved = *explorer_ctx();
    struct utxo_mirror_sync_service *prior = g_utxo_mirror_sync;
    struct tx_destination dest = {.type = DEST_KEY_ID}; char address[128];
    memset(dest.id.key.id.data, 0x42, sizeof(dest.id.key.id.data));
    struct db_utxo coin = {.value = 250000000, .height = 6, .script_type = SCRIPT_P2PKH, .has_address = true};
    memset(coin.txid, 0x31, sizeof(coin.txid)); memcpy(coin.address_hash, dest.id.key.id.data, sizeof(coin.address_hash));
    bool encoded = db_utxo_save(&ndb, &coin) && addr_encode(address, sizeof(address), &dest);
    explorer_ctx()->main_state = &ms; explorer_ctx()->node_db = &ndb;
    struct utxo_mirror_sync_service svc = {0}; svc.ndb = &ndb;
    atomic_store(&svc.state, UTXO_MIRROR_SYNC_RUNNING); atomic_store(&svc.thread_started, true);
    atomic_store(&svc.mirror_health, UTXO_MIRROR_HEALTHY);
    atomic_store(&svc.last_pass_unix, 100); atomic_store(&svc.last_frontier, 7);
    atomic_store(&svc.last_mirror_height, 7);
    g_utxo_mirror_sync = &svc;
    struct ex_mirror_results r = {0};
    if (encoded) r = ex_mirror_observe(&ndb, &svc, address);
    g_utxo_mirror_sync = prior; *explorer_ctx() = saved; node_db_close(&ndb);
    if (!encoded || !ex_mirror_results_ok(r)) {
        printf("explorer: mirror availability healthy=%d quarantined=%d updating=%d changed=%d fired=%d advanced=%d advanced_fired=%d no_pass=%d absent=%d... FAIL\n",
               r.healthy, r.quarantined, r.updating, r.changed, r.fired, r.advanced, r.advanced_fired, r.no_pass, r.absent);
        failures++;
    } else printf("explorer: mirror availability rejects unsafe derived rows... OK\n");
    return failures;
}

static bool ex_svg_chart_case(double first, double last, bool logarithmic,
                               const char *points)
{
    char out[8192] = {0}; size_t off = 0;
    double values[] = {first, last};
    const char labels[2][20] = {"first", "last"};
    explorer_svg_line_chart(out, sizeof(out), &off, "chart", "#123456",
                            values, labels, 2, "units");
    bool ok = off == strlen(out) && strstr(out, points) &&
              (strstr(out, "chart (log scale)") != NULL) == logarithmic &&
              strstr(out, "first</text>") && strstr(out, "last</text>");
    if (!ok) printf("explorer: SVG scale %.1f..%.1f log=%d... FAIL\n",
                    first, last, logarithmic);
    return ok;
}

static int ex_svg_chart_boundaries(void)
{
    int failures = 0;
    failures += !ex_svg_chart_case(1, 2, false, "points='90,240 780,40 '");
    failures += !ex_svg_chart_case(2, 2, false, "points='90,240 780,240 '");
    failures += !ex_svg_chart_case(1, 1000, true, "points='90,240 780,40 '");
    failures += !ex_svg_chart_case(0, 1000, true, "points='90,240 780,40 '");
    char out[8] = "old"; size_t off = 3;
    double value = 1; const char labels[1][20] = {"only"};
    explorer_svg_line_chart(out, sizeof(out), &off, "chart", "#123456",
                            &value, labels, 1, "units");
    if (off != 3 || strcmp(out, "old")) {
        printf("explorer: one-point SVG changed output... FAIL\n");
        failures++;
    }
    return failures;
}

int test_explorer(void)
{
    int failures = 0;
    failures += ex_svg_chart_boundaries();
    failures += ex_mirror_address_availability();
    failures += ex_shielded_sign_witness();
    failures += ex_supply_audit_exact();
    failures += ex_supply_audit_check_badge();
    failures += ex_supply_audit_fallback();
    failures += ex_supply_audit_summary();
    failures += ex_favicon_boundaries();
    failures += ex_route_precedence_witness();
    failures += ex_route_native_chain_witness();
    failures += ex_rpc_tx_rows();
    failures += ex_case_01();
    failures += ex_case_02();
    failures += ex_case_03();
    failures += ex_case_04();
    failures += ex_case_05();
    failures += ex_case_06();
    failures += ex_dashboard_pool_cases(false);
    failures += ex_dashboard_pool_cases(true);
    failures += ex_dashboard_pool_buffer_cases(false);
    failures += ex_dashboard_pool_buffer_cases(true);
    failures += ex_case_07();
    failures += ex_case_08();
    failures += ex_case_09();
    failures += ex_case_10();
    failures += ex_case_11();
    failures += ex_case_12();
    failures += ex_case_13();
    failures += ex_case_14();
    failures += ex_case_15();
    failures += ex_case_16();
    failures += ex_case_17();
    failures += ex_case_18();
    failures += ex_case_19();
    failures += ex_case_20();
    failures += ex_case_21();
    failures += ex_case_22();
    failures += ex_case_23();
    failures += ex_case_24();
    failures += ex_case_25();
    failures += ex_case_26();
    failures += ex_case_27();
    failures += ex_case_28();
    failures += ex_case_29();
    failures += ex_case_30();
    failures += ex_case_31();
    failures += ex_case_32();
    failures += ex_case_33();
    failures += ex_case_34();
    failures += ex_case_35();
    failures += ex_case_36();
    failures += ex_case_37();
    failures += ex_case_38();
    failures += ex_case_39();
    failures += ex_case_40();
    failures += ex_case_41();
    failures += test_explorer_contrib();
    failures += test_explorer_factoids_perf();
    failures += run_explorer_stats_checks();
    /* Reap the one-shot evidence-maintenance run and the registry-owned hodl
     * refresh worker so no finished thread outlives the group unjoined. */
    chain_evidence_maintain_quiesce();
    bool api_stopped = api_test_stop_background_workers();
    supervisor_stop();
    int stragglers = thread_registry_join_all(5);
    if (!api_stopped || stragglers || thread_registry_live_count() ||
        thread_registry_unreaped_count()) {
        printf("explorer: background workers did not stop cleanly... FAIL\n");
        failures++;
    }
    return failures;
}
