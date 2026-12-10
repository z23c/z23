/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: z23wallet group. Amounts, option parsing, node location (Z23 and
 * legacy zclassicd: first-wins conf, cookie paths, reasons), the HTTP/RPC
 * client against the fixture mock node (401 rules, the read-only allowlist,
 * the getwalletsummary latch, balances, the total deadline), the connection
 * model and sync verdict, the beta13 Home shell geometry and the screen
 * goldens rendered headless from fixture replies. Isolated temp directories
 * only; no real node, key, address or balance is touched. */
#include "encoding/qr.h"
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>

#include "../../../apps/z23wallet/src/zw.h"
static char observed_title[96];

static void record_window_title(struct gui_window *win, const char *title)
{
    gui_window_set_title(win, title);
    snprintf(observed_title, sizeof(observed_title), "%s", title);
}

#define gui_window_set_title record_window_title
#define zw_app_run zw_app_run_for_test
#include "../../../apps/z23wallet/src/zw_app.c"
#undef zw_app_run
#undef gui_window_set_title
#include "../../../apps/z23wallet/src/zw_node_chart.h"
#include "gui_golden_png.h"
#include <float.h>
#include <math.h>
#include "z23wallet_mock_node.h"
#include "platform/private_file.h"
#include "platform/socket_compat.h"
#include "platform/time_compat.h"
#if defined(_WIN32)
#include <afunix.h>
#include <windows.h>
typedef SOCKADDR_UN test_sse_addr;
#else
#include <sys/un.h>
#include <unistd.h>
typedef struct sockaddr_un test_sse_addr;
#endif

/* From ui_layout.c (not in ui.h). */
int32_t gui_ui_fit_px(const struct gui_ui *ui, const struct gui_node *n, const char *s, size_t len,
                      int32_t avail);
int32_t gui_ui_run_width(enum gui_font f, int32_t px, const char *s, size_t len);
/* From ui_table.c (not in ui.h). */
bool gui_ui_table_row_rect(struct gui_ui *ui, const struct gui_node *n, int64_t row, struct gui_rect *out);
void gui_virtual_clock_advance(uint64_t ns);

static int g_fail;
#define CHECK(name, cond) \
    do { \
        bool ok_ = (cond); \
        printf("  %s... %s\n", (name), ok_ ? "OK" : "FAIL"); \
        if (!ok_) g_fail++; \
    } while (0)

#define TMP "build/test-tmp/z23wallet"
#define FIX "tests/fixtures/z23wallet/rpc/"
#define ZW_TESTNET_HOME TMP "/testnet-profile"
#define COOKIE "__cookie__:fixturecookie0123456789"
#define NOW_S INT64_C(1700000016) /* fixture tiptime + 16 s */
#define ZA "zs1fixtureaddressa000000000000000000000000000000000000000000000000000000000000"
#define TA "t1fixtureaddressa000000000000000000"
#define SEND_T1 "t1KRqwQhktLV4BjbNLiuH6pb3AMoszZKcQB"
#define SEND_T2 "t1Lz5sUzNoMBWmq8qk1zS4q5A54RgF5e4Ua"
#define SEND_Z0 "zs1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqpq6d8g"
#define SEND_Z1 "zs1zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zx3shhc"
#define ZW_TESTNET_Z "ztestsapling1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqfhgwqu"
#define ZW_TESTNET_Z2 "ztestsapling1pqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqnsjnu4"
#define ZW_TESTNET_T "tmLRMgaNqwsNhJcQ725cbgiGr2HJ5FSnqV5"
#define ZW_TESTNET_TPUB "tmDddJvU8KbjorUxUQyQAW6wpduLWnF6ZnG"

static void mkdirs(const char *path)
{
    char p[512];
    snprintf(p, sizeof(p), "%s", path);
    for (char *c = p + 1; *c; c++)
        if (*c == '/') {
            *c = 0;
            mkdir(p
#if !defined(_WIN32)
                  , 0700
#endif
            );
            *c = '/';
        }
    mkdir(p
#if !defined(_WIN32)
          , 0700
#endif
    );
}

static void set_env(const char *k, const char *v)
{
#if defined(_WIN32)
    _putenv_s(k, v);
#else
    setenv(k, v, 1);
#endif
}

static void hermetic_env(void)
{
    mkdirs(TMP "/profile");
    set_env("HOME", TMP "/profile");
    set_env("USERPROFILE", TMP "/profile");
    set_env("LOCALAPPDATA", TMP "/profile/local");
    set_env("APPDATA", TMP "/profile/roaming");
}

static void write_file(const char *dir, const char *name, const char *text)
{
    char p[600];
    snprintf(p, sizeof(p), "%s/%s", dir, name);
    FILE *f = fopen(p, "wb");
    if (f) { fputs(text, f); fclose(f); }
}

static bool starts(const char *s, const char *prefix) { return !strncmp(s, prefix, strlen(prefix)); }

static void remove_file(const char *dir, const char *name)
{
    char p[600];
    snprintf(p, sizeof(p), "%s/%s", dir, name);
    remove(p);
}

/* ---- amounts, ages, versions, args ---- */

static void test_amount(void)
{
    int64_t z = -1;
    CHECK("0.00000001 is 1 zat", zw_amount_parse("0.00000001", 10, &z) && z == 1);
    CHECK("21000000 is MAX_MONEY", zw_amount_parse("21000000", 8, &z) && z == INT64_C(2100000000000000));
    CHECK("9 decimals rejected", !zw_amount_parse("0.123456789", 11, &z));
    CHECK("negative rejected", !zw_amount_parse("-1", 2, &z));
    CHECK("above MAX_MONEY rejected", !zw_amount_parse("21000000.00000001", 17, &z));
    CHECK("garbage rejected", !zw_amount_parse("1e5", 3, &z) && !zw_amount_parse(".", 1, &z));
    struct json_value v;
    json_init(&v);
    json_set_real(&v, 0.1);
    CHECK("real 0.1 is 10,000,000 zat", zw_amount_from_json(&v, &z) && z == 10000000);
    json_set_real(&v, 21000001.0);
    CHECK("real above bound rejected", !zw_amount_from_json(&v, &z));
    json_set_str(&v, "12.50000000");
    CHECK("FormatMoney string parses exactly", zw_amount_from_json(&v, &z) && z == 1250000000);
    json_free(&v);
    char b[64];
    zw_amount_format(125000000, b, sizeof(b), true);
    CHECK("[8] 125000000 zat is 1.25 ZCL", !strcmp(b, "1.25 ZCL"));
    zw_amount_format(INT64_C(123456789000), b, sizeof(b), true);
    CHECK("[8] 123456789000 zat is 1234.56789 ZCL (no grouping)", !strcmp(b, "1234.56789 ZCL"));
    zw_amount_format(0, b, sizeof(b), true);
    CHECK("[8] zero is 0 ZCL", !strcmp(b, "0 ZCL"));
    zw_amount_format_net(50000000, b, sizeof(b), true);
    CHECK("[8] testnet unit is ZCT", !strcmp(b, "0.5 ZCT"));
    zw_amount_format(1250000000, b, sizeof(b), false);
    CHECK("12.5 without unit", !strcmp(b, "12.5"));
    zw_fmt_int(3329857, b, sizeof(b));
    CHECK("heights keep comma grouping", !strcmp(b, "3,329,857"));
}

static void test_age_and_version(void)
{
    char b[48];
    zw_fmt_age(16, b, sizeof(b));
    bool s = !strcmp(b, "16 s");
    zw_fmt_age(89 * 60 + 40, b, sizeof(b));
    bool mi = !strcmp(b, "90 min") || !strcmp(b, "89 min");
    zw_fmt_age(5 * 3600 + 1700, b, sizeof(b));
    bool h = !strcmp(b, "5 h");
    zw_fmt_age(10 * 86400, b, sizeof(b));
    bool d = !strcmp(b, "10 days");
    CHECK("ages follow SyncState::formatAge", s && mi && h && d);
    zw_version_decode(2010212, b, sizeof(b));
    bool beta = !strcmp(b, "v2.1.2-beta13");
    zw_version_decode(2010350, b, sizeof(b));
    bool rel = !strcmp(b, "v2.1.3");
    zw_version_decode(2010325, b, sizeof(b));
    bool rc = !strcmp(b, "v2.1.3-rc1");
    zw_version_decode(2010351, b, sizeof(b));
    bool post = !strcmp(b, "v2.1.3-1");
    CHECK("zclassicd version decodes as beta13 does", beta && rel && rc && post);
}

static void zw_test_args(void)
{
    struct zw_options o;
    char err[160];
    char *good[] = { "z23-wallet", "--datadir=/x", "--rpcport=1234", "--node=zclassicd",
                     "--backend=headless", "--size=900x600", "--exit-after-shot", "--shot=a.png" };
    CHECK("good arguments parse", zw_args_parse(8, good, &o, err, sizeof(err)) && o.rpcport == 1234 &&
          o.profile == ZW_PROFILE_ZCLASSICD && o.width == 900 && o.exit_after_shot);
    char *testnet[] = { "z23-wallet", "--node=ironwood-testnet" };
    CHECK("Ironwood testnet selector parses",
          zw_args_parse(2, testnet, &o, err, sizeof(err)) && o.profile == ZW_PROFILE_RELEASE2);
    char *public_testnet[] = { "z23-wallet", "--node=testnet" };
    CHECK("public testnet selector parses",
          zw_args_parse(2, public_testnet, &o, err, sizeof(err)) && o.profile == ZW_PROFILE_TESTNET);
    char *legacy[] = { "z23-wallet", "--node=ironwood-rel2" };
    CHECK("legacy Ironwood selector remains compatible",
          zw_args_parse(2, legacy, &o, err, sizeof(err)) && o.profile == ZW_PROFILE_RELEASE2);
    char *sibling[] = { "z23-wallet", "--node=ironwood" };
    CHECK("ambiguous Ironwood selector refused",
          !zw_args_parse(2, sibling, &o, err, sizeof(err)));
    char *bad[] = { "z23-wallet", "--bogus=1" };
    CHECK("unknown option names itself", !zw_args_parse(2, bad, &o, err, sizeof(err)) && strstr(err, "--bogus"));
    char *bad2[] = { "z23-wallet", "--size=10x10" };
    CHECK("tiny size refused", !zw_args_parse(2, bad2, &o, err, sizeof(err)));
}

/* ---- locate ---- */

static bool has_reason(const struct zw_locate_report *r, const char *path_part, const char *reason)
{
    for (size_t i = 0; i < r->ntried; i++)
        if (strstr(r->tried[i].path, path_part) && !strcmp(r->tried[i].reason, reason)) return true;
    return false;
}

static void test_locate_z23(void)
{
    hermetic_env();
    mkdirs(TMP "/loc1");
    zw_mock_write_cookie(TMP "/loc1", COOKIE);
    write_file(TMP "/loc1", ".rpcport", "19999");
    struct zw_options o = { .datadir = TMP "/loc1" };
    struct zw_endpoint ep = {0};
    struct zw_locate_report rep = {0};
    CHECK("datadir with cookie and .rpcport is found", zw_locate(&o, &ep, &rep) && ep.port == 19999 &&
          ep.profile == ZW_PROFILE_Z23 && ep.cred_src == ZW_CRED_COOKIE && !strncmp(ep.auth, "Basic ", 6));
    mkdirs(TMP "/release2_port");
    zw_mock_write_cookie(TMP "/release2_port", COOKIE);
    remove(TMP "/release2_port/.rpcport");
    struct zw_options rel2 = { .datadir = TMP "/release2_port", .profile = ZW_PROFILE_RELEASE2 };
    CHECK("the dedicated Ironwood testnet cookie uses loopback 28123 by default",
          zw_locate(&rel2, &ep, &rep) && !strcmp(ep.host, "127.0.0.1") && ep.port == 28123);
    write_file(TMP "/release2_port", ".rpcport", "28123extra");
    CHECK("Ironwood testnet refuses malformed port without ordinary discovery or retained credentials",
          !zw_locate(&rel2, &ep, &rep) && rep.ntried == 1 && !ep.valid && !ep.auth[0]);
    o.rpcport = 7;
    CHECK("--rpcport wins over .rpcport", zw_locate(&o, &ep, &rep) && ep.port == 7);
    mkdirs(TMP "/emptydd");
    struct zw_options none = { .datadir = TMP "/emptydd", .profile = ZW_PROFILE_Z23 };
    CHECK("[22] every Z23 candidate is listed with a reason",
          !zw_locate(&none, &ep, &rep) && rep.ntried >= 2 && has_reason(&rep, "/emptydd", "no .cookie") &&
          has_reason(&rep, ".zclassic-c23", "not found"));
    zw_endpoint_wipe(&ep);
}

static void zw_testnet_fixture_env(void)
{
    set_env("HOME", ZW_TESTNET_HOME);
    set_env("USERPROFILE", ZW_TESTNET_HOME);
    set_env("LOCALAPPDATA", ZW_TESTNET_HOME "/local");
    set_env("APPDATA", ZW_TESTNET_HOME "/roaming");
}

static void zw_testnet_z23_discovery(void)
{
    zw_testnet_fixture_env();
    const char *home = ZW_TESTNET_HOME "/.zclassic-c23/testnet3";
    const char *custom = TMP "/loc_testnet";
    mkdirs(home);
    mkdirs(custom);
    zw_mock_write_cookie(home, COOKIE);
    zw_mock_write_cookie(custom, COOKIE);
    write_file(home, ".rpcport", "19023");
    remove_file(custom, ".rpcport");
    struct zw_options o = { .datadir = TMP "/loc_testnet", .profile = ZW_PROFILE_TESTNET };
    struct zw_endpoint ep = {0};
    CHECK("testnet --datadir wins and defaults to 18023",
          zw_locate(&o, &ep, NULL) && !strcmp(ep.datadir, custom) && ep.port == 18023);
    CHECK("public testnet selects the live Z23 wallet profile", ep.profile == ZW_PROFILE_Z23 && ep.testnet && !ep.regtest);
    o.datadir[0] = 0;
    CHECK("Z23 testnet3 discovery honors .rpcport",
          zw_locate(&o, &ep, NULL) && !strcmp(ep.datadir, home) && ep.port == 19023);
    zw_endpoint_wipe(&ep);
    remove_file(home, ".cookie");
    remove_file(home, ".rpcport");
    hermetic_env();
}

static void test_locate_conf(void)
{
    struct zw_endpoint ep = {0};
    struct zw_locate_report rep = {0};
    char conf[600], pass[201];
    memset(pass, 'p', 200);
    pass[200] = 0;
    mkdirs(TMP "/legacy");
    snprintf(conf, sizeof(conf), "# comment\nrpcuser=a\nrpcuser=b\nRPCUSER=x\nrpcpassword=%s\nrpcpassword=late\n", pass);
    write_file(TMP "/legacy", "zclassic.conf", conf);
    zw_mock_write_cookie(TMP "/legacy", "__cookie__:stalecookie");
    struct zw_options lo = { .datadir = TMP "/legacy", .profile = ZW_PROFILE_ZCLASSICD };
    char up[300], b64[400], want[420];
    snprintf(up, sizeof(up), "a:%s", pass);
    zw_base64((const unsigned char *)up, strlen(up), b64, sizeof(b64));
    snprintf(want, sizeof(want), "Basic %s", b64);
    CHECK("[23] conf: first value wins, keys are case-sensitive, a 200-byte password works",
          zw_locate(&lo, &ep, &rep) && !strcmp(ep.auth, want) && ep.cred_src == ZW_CRED_CONF && ep.port == 8023);
    CHECK("[24] conf credentials win over a stale .cookie", ep.cred_src == ZW_CRED_CONF &&
          strstr(ep.conf_path, "zclassic.conf"));
    write_file(TMP "/legacy", "zclassic.conf", "testnet=1\n");
    mkdirs(TMP "/legacy/testnet3");
    zw_mock_write_cookie(TMP "/legacy/testnet3", COOKIE);
    CHECK("[26] testnet=1 without rpcport: port 18023, cookie in testnet3/",
          zw_locate(&lo, &ep, &rep) && ep.port == 18023 && ep.testnet && ep.cred_src == ZW_CRED_COOKIE &&
          strstr(ep.cookie_dir, "testnet3"));
    write_file(TMP "/legacy", "zclassic.conf", "regtest=1\n");
    CHECK("[26] regtest=1 without a regtest/.cookie fails with a reason",
          !zw_locate(&lo, &ep, &rep) && has_reason(&rep, "/legacy", "no rpcpassword and no .cookie"));
    mkdirs(TMP "/legacy_other");
    zw_mock_write_cookie(TMP "/legacy_other", COOKIE);
    write_file(TMP "/legacy", "zclassic.conf", "datadir=" TMP "/legacy_other\n");
    remove_file(TMP "/legacy", ".cookie");
    CHECK("[26] datadir= in the conf moves the cookie lookup",
          zw_locate(&lo, &ep, &rep) && strstr(ep.cookie_dir, "legacy_other") && ep.cred_src == ZW_CRED_COOKIE);
    remove_file(TMP "/legacy", "zclassic.conf");
    CHECK("[22] a folder without conf or cookie says \"no zclassic.conf\"",
          !zw_locate(&lo, &ep, &rep) && has_reason(&rep, "/legacy", "no zclassic.conf"));
    zw_endpoint_wipe(&ep);
}

static void test_legacy_network_flags(void)
{
    static const struct { const char *conf; const char *subdir; } cases[] = {
        { "regtest=  # enabled\n", "/regtest" },
        { "noregtest=0\nregtest=0\n", "/regtest" },
        { "regtest=0\nnoregtest=0\n", "" },
        { "notestnet=0\n", "/testnet3" },
        { "notestnet=\ntestnet=1\n", "" },
        { "testnet=\nregtest=\n", NULL }
    };
    const char *dir = TMP "/legacy_flags";
    mkdirs(dir);
    mkdirs(TMP "/legacy_flags/regtest");
    mkdirs(TMP "/legacy_flags/testnet3");
    zw_mock_write_cookie(dir, COOKIE);
    zw_mock_write_cookie(TMP "/legacy_flags/regtest", COOKIE);
    zw_mock_write_cookie(TMP "/legacy_flags/testnet3", COOKIE);
    struct zw_options opt = { .datadir = TMP "/legacy_flags", .profile = ZW_PROFILE_ZCLASSICD };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
        struct zw_endpoint ep = {0};
        struct zw_locate_report rep = {0};
        write_file(dir, "zclassic.conf", cases[i].conf);
        bool located = zw_locate(&opt, &ep, &rep);
        if (cases[i].subdir) {
            char path[ZW_PATH];
            snprintf(path, sizeof(path), "%s%s", dir, cases[i].subdir);
            CHECK("beta15 network flags select the expected cookie and port",
                  located && !strcmp(ep.cookie_dir, path) && ep.port == (*cases[i].subdir ? 18023 : 8023));
        } else {
            CHECK("conflicting legacy networks are refused before using an available cookie",
                  !located && has_reason(&rep, dir, "Invalid combination of -regtest and -testnet."));
        }
        zw_endpoint_wipe(&ep);
    }
}

static void test_locate_reasons(void)
{
    hermetic_env();
    struct zw_endpoint ep = {0};
    struct zw_locate_report rep = {0};
    struct zw_options lo = { .profile = ZW_PROFILE_ZCLASSICD };
    CHECK("[22] the default legacy folder is listed as not found", !zw_locate(&lo, &ep, &rep) && rep.ntried == 1 &&
          !strcmp(rep.tried[0].reason, "not found"));
#if defined(_WIN32)
    set_env("APPDATA", "");
    CHECK("[22] an unset APPDATA is a tried entry, never an empty list",
          !zw_locate(&lo, &ep, &rep) && rep.ntried == 1 && !strcmp(rep.tried[0].reason, "APPDATA is not set"));
#else
    set_env("HOME", "");
    CHECK("[22] an unset HOME is a tried entry, never an empty list",
          !zw_locate(&lo, &ep, &rep) && rep.ntried == 1 && !strcmp(rep.tried[0].reason, "HOME is not set"));
#endif
    hermetic_env();
    zw_endpoint_wipe(&ep);
}

/* ---- rpc against the mock ---- */

struct node {
    struct zw_mock *mock;
    uint16_t port;
    char dir[128];
    struct zw_options opt;
    struct zw_rpc *rpc;
};

static bool node_start(struct node *n, const char *scenario, const char *tag)
{
    memset(n, 0, sizeof(*n));
    snprintf(n->dir, sizeof(n->dir), TMP "/dd_%s", tag);
    mkdirs(n->dir);
    zw_mock_write_cookie(n->dir, COOKIE);
    char sc[256];
    if (scenario) snprintf(sc, sizeof(sc), FIX "%s", scenario);
    n->mock = zw_mock_start(scenario ? sc : n->dir, n->dir, &n->port);
    if (!n->mock) return false;
    snprintf(n->opt.datadir, sizeof(n->opt.datadir), "%s", n->dir);
    n->opt.rpcport = n->port;
    n->rpc = calloc(1, sizeof(*n->rpc));
    if (n->rpc) n->rpc->opt = &n->opt;
    return n->rpc != NULL;
}

static void node_stop(struct node *n)
{
    zw_mock_stop(n->mock);
    if (n->rpc) zw_endpoint_wipe(&n->rpc->ep);
    free(n->rpc);
}

/* A legacy node: zclassic.conf in the datadir; the mock checks those creds. */
static bool legacy_start(struct node *n, const char *scenario, const char *tag, const char *conf, const char *userpass)
{
    if (!node_start(n, scenario, tag)) return false;
    write_file(n->dir, "zclassic.conf", conf);
    zw_mock_set_auth(n->mock, userpass);
    n->opt.profile = ZW_PROFILE_ZCLASSICD;
    return true;
}

static struct zw_wallet reported_holdings(struct node *n, const char *fields)
{
    char summary[480];
    snprintf(summary, sizeof(summary), "{\"schema\":\"zcl.wallet_summary.v1\",%s}", fields);
    write_file(n->dir, "walletsummary.json", summary);
    struct zw_result r = {0};
    CHECK("the wallet summary fixture answers", zw_query_run(n->rpc, ZW_Q_WALLET, &r) == ZW_OK);
    return r.wallet;
}

static void test_reported_holdings(struct node *n)
{
    struct zw_wallet w = reported_holdings(n, "\"spendable_zat\":3,\"spendable_total_zat\":6,\"pending_zat\":5,"
        "\"pending_min_confirmations_needed\":4,\"unready_zat\":2,\"public_zat\":10,"
        "\"immature_zat\":8,\"sending_zat\":9,\"reconciling_notes\":1");
    CHECK("single-send cap is separate from ready, pending and unready private funds",
          w.known && w.spendable == 3 && w.private_reported == 13 && w.total == 23 && w.pending_blocks == 4);
    w = reported_holdings(n, "\"spendable_zat\":3,\"public_zat\":7");
    CHECK("a cap without complete private buckets cannot stand in for holdings",
          w.known && w.spendable == 3 && w.private_reported < 0 && w.total < 0);
    w = reported_holdings(n, "\"spendable_zat\":0,\"spendable_total_zat\":0,\"pending_zat\":5,\"unready_zat\":0");
    CHECK("missing public funds leave the valid private report visible and the total unavailable",
          w.private_reported == 5 && w.total < 0);
    w = reported_holdings(n, "\"spendable_zat\":0,\"spendable_total_zat\":2100000000000000,"
        "\"pending_zat\":1,\"unready_zat\":0,\"public_zat\":0");
    CHECK("the private bucket sum must fit the monetary range", w.private_reported < 0 && w.total < 0);
}

static void test_wallet_balance_reports(void)
{
    struct node n;
    bool ready = node_start(&n, NULL, "balance_reports");
    CHECK("an isolated mutable balance fixture starts", ready);
    if (!ready) { node_stop(&n); return; }
    test_reported_holdings(&n);
    remove_file(n.dir, "walletsummary.json");
    struct zw_result res = {0};
    write_file(n.dir, "z_gettotalbalance.json", "{\"private\":5,\"transparent\":\"2.00000000\"}");
    CHECK("legacy ownership without an explicit total keeps the checked two-component sum",
          zw_query_run(n.rpc, ZW_Q_WALLET, &res) == ZW_OK && res.wallet.legacy &&
          res.wallet.private_reported == 500000000 && res.wallet.total == 700000000 && !res.wallet.send_allowed);
    write_file(n.dir, "z_gettotalbalance.json", "{\"private\":\"5\",\"transparent\":\"2\",\"total\":null}");
    CHECK("a malformed explicit legacy total keeps the private amount but hides the total",
          zw_query_run(n.rpc, ZW_Q_WALLET, &res) == ZW_OK && res.wallet.private_reported == 500000000 &&
          res.wallet.total < 0);
    write_file(n.dir, "z_gettotalbalance.json", "{\"private\":21000001,\"transparent\":0}");
    CHECK("legacy coin integers above the supply cap are unavailable",
          zw_query_run(n.rpc, ZW_Q_WALLET, &res) == ZW_ERR_BAD_REPLY);
    node_stop(&n);
}

static void test_rpc_basic(struct node *n)
{
    struct json_value r;
    struct zw_rpc_error e;
    json_init(&r);
    CHECK("getblockchaininfo answers", zw_rpc_call(n->rpc, "getblockchaininfo", "[]", &r, &e) == ZW_OK &&
          json_get_int(json_get(&r, "blocks")) == 1234567);
    json_free(&r);
    json_init(&r);
    zw_mock_write_cookie(n->dir, "__cookie__:rotatedcookie9876543210");
    CHECK("[25] a rotated cookie is re-read after one 401", zw_rpc_call(n->rpc, "getnetworkinfo", "[]", &r, &e) == ZW_OK);
    json_free(&r);
    json_init(&r);
    enum zw_err ee = zw_rpc_call(n->rpc, "nosuchmethod", "[]", &r, &e);
    CHECK("unknown method is an RPC error -32601", ee == ZW_ERR_RPC && e.code == -32601);
    json_free(&r);
    struct zw_result res;
    memset(&res, 0, sizeof(res));
    CHECK("walletsummary parses to integer zatoshi",
          zw_query_run(n->rpc, ZW_Q_WALLET, &res) == ZW_OK && res.wallet.spendable == 1250000000 &&
          res.wallet.send_allowed && res.wallet.current && res.profile == ZW_PROFILE_Z23);
}

/* The log was opened before the mock session, so it holds every line the session
 * wrote (cookie rotation, 401 retry), not one hand-made probe. */
static void test_log_redaction(void)
{
    zw_log("probe line with %s inside", "rotatedcookie9876543210");
    zw_log("probe line with %s inside", "fixturecookie0123456789");
    char longpass[201];
    memset(longpass, 'q', 200);
    longpass[200] = 0;
    zw_log_secret(longpass); /* a 200-byte conf password is accepted, so it must be held */
    zw_log("probe line with %s inside", longpass);
    zw_log("probe line without a secret");
    zw_log_close();
    FILE *f = fopen(TMP "/session.log", "rb");
    char log[4096] = "";
    size_t got = f ? fread(log, 1, sizeof(log) - 1, f) : 0;
    if (f) fclose(f);
    log[got] = 0;
    CHECK("the session log holds the real session lines", strstr(log, "re-reading the cookie") != NULL &&
          strstr(log, "without a secret") != NULL);
    CHECK("the session log never holds either cookie or an auth header", got > 0 &&
          !strstr(log, "rotatedcookie") && !strstr(log, "fixturecookie") && !strstr(log, "Basic ") &&
          !strstr(log, "qqqqqqqqqqqqqqqq") && strstr(log, "line withheld") != NULL);
}

static void test_rpc_legacy_latch(void)
{
    struct node n;
    struct zw_result res;
    CHECK("legacy node starts", node_start(&n, "home_legacy", "legacy"));
    memset(&res, 0, sizeof(res));
    CHECK("walletsummary -32601 falls back through getwalletsummary to z_gettotalbalance",
          zw_query_run(n.rpc, ZW_Q_WALLET, &res) == ZW_OK && res.wallet.legacy && res.wallet.spendable == 1250000000 &&
          res.wallet.publicf == 340000000 && res.profile == ZW_PROFILE_ZCLASSICD);
    unsigned before = zw_mock_request_count(n.mock);
    memset(&res, 0, sizeof(res));
    zw_query_run(n.rpc, ZW_Q_WALLET, &res);
    CHECK("[27] -32601 latches z_gettotalbalance for the session", n.rpc->missing_walletsummary &&
          n.rpc->missing_getwalletsummary && zw_mock_request_count(n.mock) == before + 1);
    node_stop(&n);
}

static void test_rpc_conf(void)
{
    struct node n;
    struct zw_result res;
    struct json_value r;
    struct zw_rpc_error e;
    CHECK("legacy conf node starts", legacy_start(&n, "legacy_conf_stale_cookie", "lconf", "rpcuser=a\nrpcpassword=pw\n", "a:pw"));
    zw_mock_write_cookie(n.dir, "__cookie__:stalecookie");
    memset(&res, 0, sizeof(res));
    CHECK("[27] getwalletsummary [0] is asked first and parsed", zw_query_run(n.rpc, ZW_Q_WALLET, &res) == ZW_OK &&
          res.wallet.spendable == 1250000000 && res.wallet.total == 1590000000 && zw_mock_saw(n.mock, "\"getwalletsummary\",\"params\":[0]"));
    json_init(&r);
    unsigned status_before = zw_mock_request_count(n.mock);
    CHECK("Ordinary wallet reads cannot poll a payment operation",
          zw_rpc_call(n.rpc, "z_getoperationstatus", "[]", &r, &e) == ZW_ERR_RPC &&
          e.code == 0 && strstr(e.message, "outside a payment confirmed in Send") &&
          zw_mock_request_count(n.mock) == status_before);
    CHECK("A missing read-only method names the unsupported RPC",
          zw_rpc_call(n.rpc, "getnetworksolps", "[17]", &r, &e) == ZW_ERR_RPC &&
          e.code == -32601 && !strcmp(e.message, "RPC -32601: the node does not support getnetworksolps."));
    unsigned before = zw_mock_request_count(n.mock);
    /* z_sendmany is on the allowlist for the Send runner (z23wallet_send); a
     * call off the list, such as sendtoaddress, is refused here. */
    enum zw_err refused = zw_rpc_call(n.rpc, "sendtoaddress", "[]", &r, &e);
    CHECK("[28] zclassicd: sendtoaddress is refused client-side and no bytes are sent", refused == ZW_ERR_RPC &&
          strstr(e.message, "is not allowed against zclassicd") && zw_mock_request_count(n.mock) == before &&
          !zw_mock_saw(n.mock, "sendtoaddress"));
    json_free(&r);
    zw_mock_set_auth(n.mock, "a:other");
    json_init(&r);
    before = zw_mock_request_count(n.mock);
    enum zw_err auth = zw_rpc_call(n.rpc, "getblockchaininfo", "[]", &r, &e);
    CHECK("[24] a 401 with conf credentials is AUTH; the cookie is not tried", auth == ZW_ERR_AUTH &&
          zw_mock_request_count(n.mock) == before + 1);
    json_free(&r);
    memset(&res, 0, sizeof(res));
    zw_query_run(n.rpc, ZW_Q_CHAIN, &res);
    struct zw_model m;
    zw_model_init(&m, ZW_PROFILE_ZCLASSICD);
    zw_model_apply(&m, &res);
    char t[600];
    zw_connect_text(&m, t, sizeof(t));
    CHECK("[24] the AUTH text names zclassic.conf", m.conn == ZW_CONN_AUTH && strstr(t, "refused the login in") &&
          strstr(t, "zclassic.conf"));
    zw_model_free(&m);
    node_stop(&n);
}

static void test_rpc_cookie_legacy(void)
{
    struct node n;
    struct zw_result res;
    CHECK("legacy cookie node starts", legacy_start(&n, "legacy_cookie", "lcookie", "server=1\n", NULL));
    memset(&res, 0, sizeof(res));
    CHECK("[25] conf without rpcpassword uses the .cookie", zw_query_run(n.rpc, ZW_Q_CHAIN, &res) == ZW_OK &&
          n.rpc->ep.cred_src == ZW_CRED_COOKIE && res.profile == ZW_PROFILE_ZCLASSICD);
    zw_mock_write_cookie(n.dir, "__cookie__:rotated");
    memset(&res, 0, sizeof(res));
    CHECK("[25] a rotated legacy cookie is re-read after one 401", zw_query_run(n.rpc, ZW_Q_CHAIN, &res) == ZW_OK);
    node_stop(&n);
}

static void test_rpc_balances_sum(void)
{
    struct node n;
    struct zw_result res;
    CHECK("balances node starts", node_start(&n, "home_public_funds", "bal"));
    memset(&res, 0, sizeof(res));
    bool ok = zw_query_run(n.rpc, ZW_Q_BALANCES, &res) == ZW_OK && res.bal && res.bal->n == 4;
    const struct zw_bal_row *r = ok ? res.bal->rows : NULL;
    CHECK("[12] per-address sums of listunspent [0] + z_listunspent [0], ascending",
          ok && strcmp(r[0].addr, r[1].addr) < 0 && !strcmp(r[0].addr, TA) && r[0].zat == 340000000 &&
          r[0].kind == ZW_ADDR_PUBLIC);
    CHECK("[12] Sapling, Sprout and transparent are classified", ok && r[1].kind == ZW_ADDR_SPROUT &&
          r[2].kind == ZW_ADDR_SAPLING);
    zw_result_release(&res);
    node_stop(&n);
}

static void test_unspent_evidence(void)
{
    struct node n;
    bool ready = node_start(&n, NULL, "unspent_evidence");
    CHECK("unspent evidence fixture starts", ready);
    if (!ready) { node_stop(&n); return; }

    write_file(n.dir, "listunspent.json",
        "[{\"address\":\"" TA "\",\"amount\":1},"
        "{\"address\":\"" TA "\",\"amount\":2,\"confirmations\":1.5},"
        "{\"address\":\"" TA "\",\"amount\":3,\"confirmations\":2.0,\"spendable\":true}]");
    write_file(n.dir, "z_listunspent.json",
        "[{\"address\":\"" ZA "\",\"amount\":1,\"confirmations\":\"1\"},"
        "{\"address\":\"" ZA "\",\"amount\":2,\"confirmations\":2,\"spendable\":\"false\"},"
        "{\"address\":\"" ZA "\",\"amount\":4,\"confirmations\":1}]");
    struct zw_result res = {0};
    bool ok = zw_query_run(n.rpc, ZW_Q_BALANCES, &res) == ZW_OK && res.bal && res.bal->n == 2;
    CHECK("only positive integral confirmations contribute to the transparent send balance",
          ok && res.bal->rows[0].unconfirmed && res.bal->rows[0].zat == 600000000 &&
          res.bal->rows[0].confirmed_zat == 300000000);
    CHECK("Sapling rows preserve totals and require a valid spendable flag when supplied",
          ok && res.bal->rows[1].unconfirmed && res.bal->rows[1].zat == 700000000 &&
          res.bal->rows[1].confirmed_zat == 400000000);
    zw_result_release(&res);
    write_file(n.dir, "listunspent.json",
        "[{\"address\":\"" TA "\",\"amount\":21000001,\"confirmations\":1}]");
    struct zw_result invalid = {0};
    CHECK("out-of-range whole coin amount invalidates the unspent report",
          zw_query_run(n.rpc, ZW_Q_BALANCES, &invalid) == ZW_ERR_BAD_REPLY && !invalid.bal);
    zw_result_release(&invalid);
    node_stop(&n);
}

static void test_rpc_balances_partial(void)
{
    struct node n;
    struct zw_result res;
    CHECK("partial-fail node starts", node_start(&n, "home_partial_fail", "pfail"));
    memset(&res, 0, sizeof(res));
    enum zw_err e = zw_query_run(n.rpc, ZW_Q_BALANCES, &res);
    struct zw_model m;
    zw_model_init(&m, ZW_PROFILE_AUTO);
    m.bal = calloc(1, sizeof(*m.bal));
    if (m.bal) { m.bal->n = 1; snprintf(m.bal->rows[0].addr, sizeof(m.bal->rows[0].addr), "%s", ZA); }
    zw_model_apply(&m, &res);
    CHECK("[13] one list failing publishes nothing; the previous rows stay", e == ZW_ERR_RPC && !res.bal &&
          m.bal && m.bal->n == 1 && !strcmp(m.bal->rows[0].addr, ZA));
    zw_model_free(&m);
    node_stop(&n);
    CHECK("unconfirmed node starts", node_start(&n, "home_unconfirmed", "unconf"));
    memset(&res, 0, sizeof(res));
    bool ok = zw_query_run(n.rpc, ZW_Q_BALANCES, &res) == ZW_OK && res.bal;
    CHECK("[14] a 0-conf UTXO marks its address and the wallet", ok && res.bal->any_unconfirmed &&
          res.bal->rows[0].unconfirmed && res.bal->rows[0].kind == ZW_ADDR_PUBLIC && !res.bal->rows[1].unconfirmed);
    zw_result_release(&res);
    node_stop(&n);
}

static void test_rpc_stalled(void)
{
    struct node n;
    struct zw_result res;
    CHECK("stalled node starts", node_start(&n, "stalled_recv", "stall"));
    n.rpc->deadline_ms = 400;
    memset(&res, 0, sizeof(res));
    uint64_t t0 = gui_now_ns();
    enum zw_err e = zw_query_run(n.rpc, ZW_Q_CHAIN, &res);
    uint64_t ms = (gui_now_ns() - t0) / 1000000u;
    int phase_after = atomic_load(&n.rpc->phase);
    CHECK("[29] accept-and-never-reply ends at the total deadline as TIMEOUT", e == ZW_ERR_TIMEOUT && ms < 1500);
    CHECK("[30] a node that accepted but did not answer is not handed over to zclassicd", !n.rpc->z23_refused);
    char line[160];
    zw_watchdog_line(ZW_PHASE_RECV, 8023, line, sizeof(line));
    CHECK("[29] the watchdog line names the phase and endpoint",
          !strcmp(line, "worker: no reply after 6 s (phase=recv, 127.0.0.1:8023)") && phase_after == ZW_PHASE_IDLE);
    struct zw_model m;
    zw_model_init(&m, ZW_PROFILE_AUTO);
    zw_model_apply(&m, &res);
    char t[300];
    zw_connect_text(&m, t, sizeof(t));
    CHECK("[29] the UI shows the refused text naming host:port", m.conn == ZW_CONN_REFUSED &&
          strstr(t, "isn't answering") && strstr(t, "127.0.0.1:"));
    n.rpc->deadline_ms = 5000;
    memset(&res, 0, sizeof(res));
    t0 = gui_now_ns();
    e = zw_query_run(n.rpc, ZW_Q_CHAIN, &res);
    ms = (gui_now_ns() - t0) / 1000000u;
    printf("    next poll after %llu ms\n", (unsigned long long)ms);
    CHECK("[29] the next poll succeeds once the node answers", e == ZW_OK);
    zw_model_free(&m);
    node_stop(&n);
}

/* Stop must return while the silent hold is still in progress. */
static void test_silent_hold_stops(void)
{
    struct node n;
    struct zw_result res;
    CHECK("silent hold node starts", node_start(&n, "stalled_recv", "stall_stop"));
    if (!n.rpc) return;
    n.rpc->deadline_ms = 400;
    memset(&res, 0, sizeof(res));
    enum zw_err e = zw_query_run(n.rpc, ZW_Q_CHAIN, &res);
    CHECK("a silent hold still times out", e == ZW_ERR_TIMEOUT);
    uint64_t t0 = gui_now_ns();
    node_stop(&n);
    uint64_t ms = (gui_now_ns() - t0) / 1000000u;
    printf("    silent hold stops after %llu ms\n", (unsigned long long)ms);
    CHECK("stopping during a silent hold returns promptly", ms < 500);
}

static void test_rpc_auto_prefers_z23(void)
{
    struct node z, l;
    hermetic_env();
    CHECK("both nodes start", node_start(&z, "home_synced", "auto_z23") &&
          legacy_start(&l, "legacy_conf", "auto_legacy", "rpcuser=u\nrpcpassword=p\n", "u:p"));
    struct zw_options o = { .profile = ZW_PROFILE_AUTO };
    snprintf(o.datadir, sizeof(o.datadir), "%s", z.dir);
    char port[16];
    snprintf(port, sizeof(port), "%u", (unsigned)z.port);
    write_file(z.dir, ".rpcport", port);
    struct zw_rpc *r = calloc(1, sizeof(*r));
    struct zw_result res;
    memset(&res, 0, sizeof(res));
    if (r) r->opt = &o;
    CHECK("[30] auto picks Z23 when both run", r && zw_query_run(r, ZW_Q_CHAIN, &res) == ZW_OK &&
          res.profile == ZW_PROFILE_Z23 && res.port == z.port);
    struct zw_model m;
    zw_model_init(&m, ZW_PROFILE_AUTO);
    zw_model_apply(&m, &res);
    char line[200];
    zw_node_line(&m, line, sizeof(line));
    CHECK("[30] the node line names the kind and port", starts(line, "Node: Z23 at 127.0.0.1:"));
    if (r) zw_endpoint_wipe(&r->ep);
    free(r);
    zw_model_free(&m);
    node_stop(&z);
    node_stop(&l);
}

#if defined(_WIN32)
#define LEGACY_HOME TMP "/fbprofile/roaming/ZClassic"
#elif defined(__APPLE__)
#define LEGACY_HOME TMP "/fbprofile/Library/Application Support/ZClassic"
#else
#define LEGACY_HOME TMP "/fbprofile/.zclassic"
#endif

/* R7 on the owner's machine: a stale Z23 cookie whose port is dead, and a
 * zclassicd in its default folder. The dead port is a full accept queue, so
 * the connect times out (as a refused loopback connect does on Windows)
 * instead of being refused at once (as on Linux). */
static void test_rpc_auto_fallback_dead_port(void)
{
    struct node l;
    hermetic_env();
    set_env("HOME", TMP "/fbprofile"); /* its own profile: the shared one never holds a zclassicd */
    set_env("APPDATA", TMP "/fbprofile/roaming");
    uint16_t dead = 0;
    struct zw_blackhole *bh = zw_mock_blackhole_start(&dead);
    CHECK("a dead Z23 port and a zclassicd start", bh && node_start(&l, "legacy_conf", "fb_legacy"));
    zw_mock_set_auth(l.mock, "u:p");
    char conf[128], port[16];
    mkdirs(LEGACY_HOME);
    snprintf(conf, sizeof(conf), "rpcuser=u\nrpcpassword=p\nrpcport=%u\n", (unsigned)l.port);
    write_file(LEGACY_HOME, "zclassic.conf", conf);
    mkdirs(TMP "/dd_fb_z23");
    zw_mock_write_cookie(TMP "/dd_fb_z23", COOKIE);
    snprintf(port, sizeof(port), "%u", (unsigned)dead);
    write_file(TMP "/dd_fb_z23", ".rpcport", port);
    struct zw_options o = { .profile = ZW_PROFILE_AUTO, .datadir = TMP "/dd_fb_z23" };
    struct zw_rpc *r = calloc(1, sizeof(*r));
    struct zw_result res;
    memset(&res, 0, sizeof(res));
    if (r) r->opt = &o;
    uint64_t t0 = gui_now_ns();
    enum zw_err e = r ? zw_query_run(r, ZW_Q_CHAIN, &res) : ZW_ERR_NOMEM;
    uint64_t ms = (gui_now_ns() - t0) / 1000000u;
    printf("    fallback took %llu ms\n", (unsigned long long)ms);
    CHECK("[30] a connect TIMEOUT counts as unreachable; a receive TIMEOUT does not",
          zw_rpc_unreachable(ZW_ERR_TIMEOUT, ZW_PHASE_CONNECT) && zw_rpc_unreachable(ZW_ERR_REFUSED, ZW_PHASE_CONNECT) &&
          !zw_rpc_unreachable(ZW_ERR_TIMEOUT, ZW_PHASE_RECV));
    CHECK("[30] auto: a Z23 port that does not answer falls back to zclassicd in the same query",
          e == ZW_OK && res.profile == ZW_PROFILE_ZCLASSICD && res.port == l.port && ms < 1500);
    memset(&res, 0, sizeof(res));
    unsigned before = zw_mock_request_count(l.mock);
    CHECK("[30] later queries stay on zclassicd", r && zw_query_run(r, ZW_Q_CHAIN, &res) == ZW_OK &&
          res.profile == ZW_PROFILE_ZCLASSICD && zw_mock_request_count(l.mock) == before + 1);
    if (r) zw_endpoint_wipe(&r->ep);
    free(r);
    remove_file(LEGACY_HOME, "zclassic.conf");
    hermetic_env(); /* back to the profile without a zclassicd */
    zw_mock_blackhole_stop(bh);
    node_stop(&l);
}

static void check_balance_fallback_app(struct zw_result *res, struct zw_options *o,
                                       struct zw_mock *old, struct zw_mock *replacement)
{
    struct app a = {0};
    a.o = o;
    zw_model_init(&a.model, ZW_PROFILE_AUTO);
    a.model.send = zw_send_new();
    a.screen = ZW_SCREEN_HOME;
    drain_result(&a, res);
    CHECK("cross-endpoint balances are not published or fresh", !a.model.bal && !a.model.rcv.fresh && !a.model.rcv.list);
    home_shield(&a, NULL);
    send_action(&a, "send.confirm.go");
    CHECK("mixed balances cannot prepare a draft or runner", a.screen == ZW_SCREEN_HOME &&
          !a.model.send->form.to[0].addr[0] && !a.model.send->pending.n && !a.model.send->runner);
    CHECK("mixed fallback sends nothing", !zw_mock_saw(old, "\"method\":\"z_sendmany\"") &&
          !zw_mock_saw(replacement, "\"method\":\"z_sendmany\""));
    zw_send_free(a.model.send);
    free(a.model.rcv.list);
    zw_model_free(&a.model);
}

static void test_rpc_balance_fallback(void)
{
    struct node z, l;
    hermetic_env();
    set_env("HOME", TMP "/fbprofile");
    set_env("APPDATA", TMP "/fbprofile/roaming");
    CHECK("balance fallback nodes start", node_start(&z, "send_success", "balance_fb_z23") &&
          legacy_start(&l, "home_legacy", "balance_fb_legacy", "rpcuser=u\nrpcpassword=p\n", "u:p"));
    zw_mock_stop_after(z.mock, "listunspent");
    char conf[128];
    mkdirs(LEGACY_HOME);
    snprintf(conf, sizeof(conf), "rpcuser=u\nrpcpassword=p\nrpcport=%u\n", (unsigned)l.port);
    write_file(LEGACY_HOME, "zclassic.conf", conf);
    char port[16];
    snprintf(port, sizeof(port), "%u", (unsigned)z.port);
    write_file(z.dir, ".rpcport", port);
    struct zw_options o = { .profile = ZW_PROFILE_AUTO };
    snprintf(o.datadir, sizeof(o.datadir), "%s", z.dir);
    struct zw_rpc *r = calloc(1, sizeof(*r));
    if (r) r->opt = &o;
    struct zw_result res;
    memset(&res, 0, sizeof(res));
    enum zw_err e = r ? zw_query_run(r, ZW_Q_BALANCES, &res) : ZW_ERR_NOMEM;
    CHECK("the shielded balance call falls back to the replacement", e == ZW_ERR_REFUSED &&
          res.profile == ZW_PROFILE_ZCLASSICD && res.port == l.port);
    CHECK("old transparent and new shielded calls both happen without publishing a mix", !res.bal &&
          zw_mock_saw(z.mock, "\"method\":\"listunspent\"") && zw_mock_saw(l.mock, "\"method\":\"z_listunspent\""));
    if (e == ZW_OK) {
        zw_result_release(&res);
        if (r) zw_endpoint_wipe(&r->ep);
        free(r);
        remove_file(LEGACY_HOME, "zclassic.conf");
        hermetic_env();
        node_stop(&z);
        node_stop(&l);
        return;
    }
    check_balance_fallback_app(&res, &o, z.mock, l.mock);
    if (r) zw_endpoint_wipe(&r->ep);
    free(r);
    remove_file(LEGACY_HOME, "zclassic.conf");
    hermetic_env();
    node_stop(&z);
    node_stop(&l);
}

/* listunspent leaves "address" out for multisig and nonstandard scripts. */
static void test_rpc_unspent_without_address(void)
{
    struct node n;
    struct zw_result res;
    CHECK("multisig node starts", node_start(&n, "home_multisig", "msig"));
    memset(&res, 0, sizeof(res));
    enum zw_err e = zw_query_run(n.rpc, ZW_Q_BALANCES, &res);
    CHECK("[12] a UTXO without an address is skipped; the other rows still show",
          e == ZW_OK && res.bal && res.bal->n == 4 && !strcmp(res.bal->rows[0].addr, TA) &&
          res.bal->rows[0].zat == 340000000);
    zw_result_release(&res);
    node_stop(&n);
}

/* The standalone mock moves fixture tip times; the tests keep the fixed clock. */
static void test_mock_clock_shift(void)
{
    struct node n;
    struct zw_result res;
    CHECK("clock node starts", node_start(&n, "home_synced", "clock"));
    memset(&res, 0, sizeof(res));
    bool fixed = zw_query_run(n.rpc, ZW_Q_CHAIN, &res) == ZW_OK && res.chain.tiptime == NOW_S - 16;
    zw_mock_set_clock_shift(n.mock, 1000);
    memset(&res, 0, sizeof(res));
    CHECK("the mock clock shift moves tiptime and leaves the default fixed", fixed &&
          zw_query_run(n.rpc, ZW_Q_CHAIN, &res) == ZW_OK && res.chain.tiptime == NOW_S - 16 + 1000 &&
          res.chain.blocks == 1234567);
    node_stop(&n);
}

static void test_release2_profile(void)
{
    struct node n;
    bool started = node_start(&n, NULL, "release2_profile");
    CHECK("Ironwood testnet loopback fixture opens", started);
    if (!started) { node_stop(&n); return; }
    n.opt.profile = ZW_PROFILE_RELEASE2;
    struct json_value v = {0};
    struct zw_rpc_error e = {0};
    write_file(n.dir, "getblockhash.json", "\"0eadaa0b42b377b8d05d1a9b313f1795b8ac4553217a5d06b0f66cddff8c78e7\"");
    write_file(n.dir, "walletsummary.json", "{\"spendable_zat\":500000000}");
    static const char *const ids[] = {"ironwood-rel2", "main", "ironwood", "ironwood-rel2-extra"};
    for (size_t i = 0; i < sizeof(ids) / sizeof(ids[0]); ++i) {
        char chain[100];
        snprintf(chain, sizeof(chain), "{\"chain\":\"%s\"}", ids[i]);
        write_file(n.dir, "getblockchaininfo.json", chain);
        CHECK("only the exact Ironwood testnet identity reads the wallet",
              zw_rpc_call(n.rpc, "walletsummary", "[]", &v, &e) == (i ? ZW_ERR_BAD_REPLY : ZW_OK) &&
              zw_mock_calls(n.mock, "walletsummary") == 1);
    }
    write_file(n.dir, "getblockchaininfo.json", "{\"chain\":\"ironwood-rel2\"}");
    write_file(n.dir, "getblockhash.json", "\"different genesis\"");
    CHECK("wrong genesis cannot reveal balances", zw_rpc_call(n.rpc, "walletsummary", "[]", &v, &e) == ZW_ERR_BAD_REPLY &&
          zw_mock_calls(n.mock, "walletsummary") == 1);
    write_file(n.dir, "getblockchaininfo.json", "{\"chain\":\"ironwood-rel2\"}");
    write_file(n.dir, "getblockhash.json", "\"0eadaa0b42b377b8d05d1a9b313f1795b8ac4553217a5d06b0f66cddff8c78e7\"");
    n.rpc->send_flow = n.rpc->may_send = false;
    CHECK("Ironwood testnet still refuses sends outside the confirmed send flow",
          zw_rpc_call(n.rpc, "z_sendmany", "[]", &v, &e) == ZW_ERR_RPC &&
          !zw_mock_calls(n.mock, "z_sendmany"));
    json_free(&v);
    node_stop(&n);
}

static void test_rpc(void)
{
    test_release2_profile();
    hermetic_env();
    remove(TMP "/session.log");
    zw_log_open(TMP "/session.log");
    struct node n;
    CHECK("mock node starts", node_start(&n, "home_synced", "rpc"));
    test_rpc_basic(&n);
    test_log_redaction();
    node_stop(&n);
    test_rpc_legacy_latch();
    test_rpc_conf();
    test_rpc_cookie_legacy();
    test_rpc_balances_sum();
    test_unspent_evidence();
    test_rpc_balances_partial();
    test_rpc_stalled();
    test_silent_hold_stops();
    test_rpc_auto_prefers_z23();
    test_rpc_auto_fallback_dead_port();
    test_rpc_balance_fallback();
    test_rpc_unspent_without_address();
    test_mock_clock_shift();
}

/* A peer that accepts and closes without a byte, and one that sends half a header,
 * must be an error, never a crash: parse_reply used to strstr a NULL buffer. */
static void test_hostile_peers(void)
{
    static const struct { const char *scenario, *what; } cases[] = {
        { "peer_closes", "a peer that closes without a byte" },
        { "peer_truncated", "a peer that sends half a header" },
    };
    hermetic_env();
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        struct node n;
        char label[128];
        snprintf(label, sizeof(label), "%s starts", cases[i].what);
        CHECK(label, node_start(&n, cases[i].scenario, cases[i].scenario));
        struct json_value r;
        struct zw_rpc_error e;
        json_init(&r);
        enum zw_err err = zw_rpc_call(n.rpc, "getblockchaininfo", "[]", &r, &e);
        snprintf(label, sizeof(label), "%s is a BAD_REPLY, not a crash", cases[i].what);
        CHECK(label, err == ZW_ERR_BAD_REPLY && zw_mock_request_count(n.mock) >= 1);
        json_free(&r);
        struct zw_result res;
        memset(&res, 0, sizeof(res));
        struct zw_model m;
        zw_model_init(&m, ZW_PROFILE_AUTO);
        zw_query_run(n.rpc, ZW_Q_CHAIN, &res);
        zw_model_apply(&m, &res);
        snprintf(label, sizeof(label), "%s shows as a bad reply on Connect", cases[i].what);
        CHECK(label, m.conn == ZW_CONN_BAD_REPLY);
        zw_model_free(&m);
        node_stop(&n);
    }
}

/* Wall-clock milliseconds: gui_now_ns is the virtual clock once a headless window exists. */
static uint64_t real_ms(void)
{
    struct timespec ts;
    timespec_get(&ts, TIME_UTC);
    return (uint64_t)ts.tv_sec * 1000u + (uint64_t)ts.tv_nsec / 1000000u;
}

/* Shutdown while the node never answers: stop must shut the socket down and join
 * well inside the 5 s receive timeout, and only then may the window be freed. */
static void test_worker_shutdown(void)
{
    struct node n;
    hermetic_env();
    CHECK("silent node starts", node_start(&n, "peer_silent", "silent"));
    struct gui_window_desc d = { .title_utf8 = "w", .width = 100, .height = 100, .surface = GUI_SURFACE_CPU,
                                 .backend = GUI_BACKEND_HEADLESS };
    struct gui_window *win = NULL;
    char err[64];
    gui_window_open(&d, &win, err, sizeof(err));
    struct zw_worker *w = zw_worker_start(win, &n.opt);
    zw_worker_enqueue(w, ZW_Q_CHAIN, 0);
    for (int i = 0; i < 400 && zw_mock_request_count(n.mock) == 0; i++) {
        struct timespec ts = { 0, 5000000 };
        nanosleep(&ts, NULL); /* real-clock: polls a real loopback socket and worker thread, there is no fake-clock seam */
    }
    CHECK("the worker is blocked on a node that never answers", zw_mock_request_count(n.mock) >= 1 &&
          zw_worker_busy(w));
    struct timespec hold = { 0, 300000000L };
    nanosleep(&hold, NULL);
    CHECK("it is still blocked 300 ms later", zw_worker_busy(w));
    uint64_t t0 = real_ms();
    zw_worker_stop(w);
    uint64_t ms = real_ms() - t0;
    printf("    worker stop took %llu ms\n", (unsigned long long)ms);
    CHECK("stop returns within 1 s (the receive timeout is 5 s)", ms < 1000);
    gui_window_close(win); /* nothing may wake or read this window any more (run under ASan) */
    node_stop(&n);
}

/* Wait (real time) for one result; returns its error or -1 after limit_ms. */
static int wait_result(struct zw_worker *w, uint64_t limit_ms, uint64_t *took_ms)
{
    struct zw_result out[4];
    uint64_t t0 = real_ms();
    while (real_ms() - t0 < limit_ms) {
        size_t k = zw_worker_drain(w, out, 4);
        if (k) {
            *took_ms = real_ms() - t0;
            int err = (int)out[0].err;
            for (size_t i = 0; i < k; i++) zw_result_release(&out[i]);
            return err;
        }
        platform_sleep_ms(5); /* real-clock: polls a real loopback socket and worker thread, there is no fake-clock seam */
    }
    return -1;
}

static void test_activity_network_handover(void)
{
    struct zw_model m;
    zw_model_init(&m, ZW_PROFILE_ZCLASSICD);
    struct zw_result chain = { .kind = ZW_Q_CHAIN, .profile = ZW_PROFILE_ZCLASSICD,
                               .port = 18232, .testnet = true, .regtest = true };
    snprintf(chain.chain.chain, sizeof(chain.chain.chain), "regtest");
    zw_model_apply(&m, &chain);
    struct zw_result old = { .kind = ZW_Q_ACTIVITY, .profile = chain.profile, .port = chain.port,
                             .testnet = true, .regtest = true };
    old.act = calloc(1, sizeof(*old.act));
    CHECK("old network history is visible", zw_model_apply(&m, &old) && m.act);
    struct zw_result wrong_network = old;
    wrong_network.regtest = false;
    CHECK("a testnet history reply cannot replace a regtest view on the same port",
          !zw_model_apply(&m, &wrong_network));
    chain.regtest = false;
    snprintf(chain.chain.chain, sizeof(chain.chain.chain), "test");
    CHECK("same-port network change retires history", zw_model_apply(&m, &chain) && !m.act && !m.av.loaded);
    CHECK("late regtest history is discarded", !zw_model_apply(&m, &old));
    chain.generation = m.generation;
    snprintf(chain.chain.chain, sizeof(chain.chain.chain), "ironwood-rel2");
    CHECK("a different reported chain with the same config flags starts a new generation",
          zw_model_apply(&m, &chain) && chain.generation != m.generation);
    zw_model_free(&m);
}

static void test_activity_page_fingerprint(void)
{
    struct zw_activity page = {0};
    zw_activity_finish(&page);
    uint64_t empty = page.fp;
    page.more = true;
    zw_activity_finish(&page);
    CHECK("unread older history changes the display fingerprint", page.fp != empty);
    page.more = false;
    page.partial = true;
    zw_activity_finish(&page);
    CHECK("an outstanding lookup changes the display fingerprint", page.fp != empty);
    page.partial = false;
    page.cut = true;
    zw_activity_finish(&page);
    CHECK("a truncated page changes the display fingerprint", page.fp != empty);
}

static void test_activity_handover_before_chain(void)
{
    struct zw_model m;
    zw_model_init(&m, ZW_PROFILE_ZCLASSICD);
    struct zw_result net = { .kind = ZW_Q_NET, .profile = ZW_PROFILE_ZCLASSICD,
                             .port = 18232, .testnet = true, .regtest = true };
    zw_model_apply(&m, &net);
    struct zw_result history = net;
    history.kind = ZW_Q_ACTIVITY;
    history.act = calloc(1, sizeof(*history.act));
    CHECK("regtest history may arrive before its chain details",
          zw_model_apply(&m, &history) && m.act && !m.have_chain);
    net.regtest = false;
    CHECK("testnet at the same endpoint retires pre-chain regtest history",
          zw_model_apply(&m, &net) && !m.act && !m.av.loaded && !m.regtest);
    CHECK("late pre-chain regtest reply belongs to the retired generation",
          history.generation != m.generation && !zw_model_apply(&m, &history));
    zw_model_free(&m);
}

static bool await_activity(struct zw_worker *w, struct zw_result *reply)
{
    uint64_t start = real_ms();
    while (real_ms() - start < 2000 && zw_worker_busy(w)) {
        if (zw_worker_drain(w, reply, 1)) return reply->kind == ZW_Q_ACTIVITY && reply->err == ZW_OK;
        platform_sleep_ms(5); /* real-clock: awaits a real worker and loopback socket */
    }
    return false;
}

/* F5's fresh chain may finish while an old-generation history result still
 * awaits UI dispatch. Each reply may release only its own generation's slot. */
static void test_activity_refresh_generation(void)
{
    struct node n;
    hermetic_env();
    if (!node_start(&n, "activity_z23", "activity_refresh")) {
        CHECK("activity refresh fixture starts", false);
        return;
    }
    struct gui_window_desc d = { .title_utf8 = "w", .width = 100, .height = 100,
                                 .surface = GUI_SURFACE_CPU, .backend = GUI_BACKEND_HEADLESS };
    struct gui_window *win = NULL;
    char err[64];
    gui_window_open(&d, &win, err, sizeof(err));
    struct zw_worker *w = zw_worker_start(win, &n.opt);
    struct zw_model m;
    zw_model_init(&m, ZW_PROFILE_Z23);
    m.conn = ZW_CONN_ONLINE;
    zw_q_activity_force();
    struct zw_result previous = {0}, current = {0};
    zw_q_activity_poll(w, &m);
    CHECK("initial history job returns", await_activity(w, &previous));
    m.generation++;
    zw_q_activity_force();
    zw_q_activity_poll(w, &m);
    CHECK("fresh chain requests history while the previous reply awaits dispatch",
          await_activity(w, &current) && current.generation == m.generation);
    CHECK("previous history leaves the model unchanged", !zw_model_apply(&m, &previous));
    zw_q_activity_poll(w, &m);
    CHECK("a discarded reply keeps the newer history job coalesced", !zw_worker_busy(w));
    zw_q_activity_done(current.generation);
    zw_result_release(&current);
    zw_q_activity_force();
    zw_worker_stop(w);
    gui_window_close(win);
    zw_model_free(&m);
    node_stop(&n);
}

/* R9 restart: the watchdog's zw_worker_restart ends the stuck request within a
 * wait slice (not at the 5 s deadline), the next job locates afresh, and the
 * abort does not leak into that next job. */
static void test_worker_restart(void)
{
    struct node n;
    hermetic_env();
    CHECK("silent node starts", node_start(&n, "peer_silent", "restart"));
    struct gui_window_desc d = { .title_utf8 = "w", .width = 100, .height = 100, .surface = GUI_SURFACE_CPU,
                                 .backend = GUI_BACKEND_HEADLESS };
    struct gui_window *win = NULL;
    char err[64];
    gui_window_open(&d, &win, err, sizeof(err));
    struct zw_worker *w = zw_worker_start(win, &n.opt);
    zw_worker_enqueue(w, ZW_Q_CHAIN, 0);
    for (int i = 0; i < 400 && zw_mock_request_count(n.mock) == 0; i++)
        platform_sleep_ms(5); /* real-clock: polls a real loopback socket and worker thread, there is no fake-clock seam */
    platform_sleep_ms(100); /* real-clock: polls a real loopback socket and worker thread, there is no fake-clock seam */
    CHECK("the worker is stuck on a node that never answers", zw_worker_busy(w));
    zw_worker_restart(w);
    uint64_t ms = 0;
    int e1 = wait_result(w, 3000, &ms);
    printf("    restart ended the stuck request in %llu ms\n", (unsigned long long)ms);
    CHECK("[29] restart ends the stuck request well before its 5 s deadline", e1 == (int)ZW_ERR_IO && ms < 1000);
    CHECK("[29] the restart is still pending for the next job", zw_worker_reset_pending(w));
    unsigned before = zw_mock_request_count(n.mock);
    zw_worker_enqueue(w, ZW_Q_CHAIN, 0);
    for (int i = 0; i < 400 && zw_mock_request_count(n.mock) == before; i++)
        platform_sleep_ms(5); /* real-clock: polls a real loopback socket and worker thread, there is no fake-clock seam */
    platform_sleep_ms(300); /* real-clock: polls a real loopback socket and worker thread, there is no fake-clock seam */
    CHECK("[29] the next job applied the reset and is not aborted by the old restart",
          !zw_worker_reset_pending(w) && zw_mock_request_count(n.mock) > before && zw_worker_busy(w));
    zw_worker_stop(w);
    gui_window_close(win);
    node_stop(&n);
}

/* The watchdog measures from the worker's last progress, not from the enqueue. A
 * BALANCES job is two node calls of ~4 s each (about 8 s, past the 6 s window): the
 * stall time must never reach the window, so no restart. A worker that is truly
 * stuck makes no progress, its stall time grows, and the window ends in a restart. */
#define WATCHDOG_WINDOW_MS 6000u
static void test_watchdog_progress(void)
{
    struct node n;
    hermetic_env();
    CHECK("two-call slow node starts", node_start(&n, "slow_balances", "slowbal"));
    struct gui_window_desc d = { .title_utf8 = "w", .width = 100, .height = 100, .surface = GUI_SURFACE_CPU,
                                 .backend = GUI_BACKEND_HEADLESS };
    struct gui_window *win = NULL;
    char err[64];
    gui_window_open(&d, &win, err, sizeof(err));
    struct zw_worker *w = zw_worker_start(win, &n.opt);
    zw_worker_enqueue(w, ZW_Q_BALANCES, 0);
    uint64_t t0 = real_ms(), max_stall = 0, took = 0;
    bool restart_due = false;
    int e = -1;
    struct zw_result out[4];
    while (e < 0 && real_ms() - t0 < 15000) {
        uint64_t st = zw_worker_stall_ms(w);
        if (st > max_stall) max_stall = st;
        if (zw_watchdog_remaining_ms(st, WATCHDOG_WINDOW_MS) == 0) restart_due = true;
        size_t k = zw_worker_drain(w, out, 4);
        if (k) {
            e = (int)out[0].err;
            took = real_ms() - t0;
            for (size_t i = 0; i < k; i++) zw_result_release(&out[i]);
        }
        platform_sleep_ms(20); /* real-clock: polls a real loopback socket and worker thread, there is no fake-clock seam */
    }
    printf("    two 4 s calls: job took %llu ms, longest stall %llu ms\n", (unsigned long long)took,
           (unsigned long long)max_stall);
    CHECK("[29] a job of two ~4 s calls completes", e == (int)ZW_OK && took >= 7500);
    CHECK("[29] it outlasts the watchdog window, yet the watchdog never comes due",
          took > WATCHDOG_WINDOW_MS && !restart_due && max_stall < WATCHDOG_WINDOW_MS);
    CHECK("an idle worker has no stall", zw_worker_stall_ms(w) == 0);
    zw_worker_stop(w);
    gui_window_close(win);
    node_stop(&n);
}

static void test_watchdog_stuck(void)
{
    struct node n;
    hermetic_env();
    CHECK("silent node starts", node_start(&n, "peer_silent", "wdstuck"));
    struct gui_window_desc d = { .title_utf8 = "w", .width = 100, .height = 100, .surface = GUI_SURFACE_CPU,
                                 .backend = GUI_BACKEND_HEADLESS };
    struct gui_window *win = NULL;
    char err[64];
    gui_window_open(&d, &win, err, sizeof(err));
    struct zw_worker *w = zw_worker_start(win, &n.opt);
    zw_worker_enqueue(w, ZW_Q_CHAIN, 0);
    platform_sleep_ms(1200); /* real-clock: polls a real loopback socket and worker thread, there is no fake-clock seam */
    uint64_t st = zw_worker_stall_ms(w);
    CHECK("[29] a stuck worker's stall time keeps growing", zw_worker_busy(w) && st >= 1000 && st < WATCHDOG_WINDOW_MS);
    CHECK("the window ends exactly at the stall limit",
          zw_watchdog_remaining_ms(st, WATCHDOG_WINDOW_MS) == WATCHDOG_WINDOW_MS - (uint32_t)st &&
          zw_watchdog_remaining_ms(WATCHDOG_WINDOW_MS - 1, WATCHDOG_WINDOW_MS) == 1 &&
          zw_watchdog_remaining_ms(WATCHDOG_WINDOW_MS, WATCHDOG_WINDOW_MS) == 0 &&
          zw_watchdog_remaining_ms(WATCHDOG_WINDOW_MS * 3, WATCHDOG_WINDOW_MS) == 0);
    zw_worker_restart(w); /* what watchdog_fired does once remaining is 0 */
    uint64_t ms = 0;
    int e1 = wait_result(w, 3000, &ms);
    CHECK("[29] the restart ends the stuck job at once", e1 == (int)ZW_ERR_IO && ms < 1000);
    zw_worker_stop(w);
    gui_window_close(win);
    node_stop(&n);
}

/* Nothing listens: the connect ends REFUSED at once, not as a TIMEOUT at the 500 ms
 * connect cap (Windows: no SYN retransmission after the RST, and the writable wait also
 * watches the exception set; see platform_socket_connect_fail_fast). */
static void test_connect_refused_fast(void)
{
    struct node n;
    hermetic_env();
    CHECK("a node starts to lend its port", node_start(&n, "peer_silent", "refused_fast"));
    uint16_t closed = n.port;
    node_stop(&n); /* the port is closed again */
    struct zw_endpoint ep = { .port = closed };
    struct zw_buf reply = {0};
    int status = 0;
    uint64_t t0 = real_ms();
    enum zw_err e = zw_http_post(&ep, "{}", 2, &reply, 5000, &status, NULL, NULL);
    uint64_t ms = real_ms() - t0;
    printf("    closed loopback port: %d after %llu ms\n", (int)e, (unsigned long long)ms);
    CHECK("[30] a closed loopback port is REFUSED quickly, not a connect TIMEOUT",
          e == ZW_ERR_REFUSED && ms < 400);
    zw_buf_free(&reply);
}

/* The headless backend runs the UI on a virtual clock that only a script
 * advances. The request deadline and the connect cap must still pass in real
 * time on the worker, or a headless run against a dead port or a silent node
 * hangs until the script moves the clock. */
static void test_http_deadline_headless(void)
{
    struct node n;
    hermetic_env();
    struct gui_window_desc d = { .title_utf8 = "w", .width = 100, .height = 100, .surface = GUI_SURFACE_CPU,
                                 .backend = GUI_BACKEND_HEADLESS };
    struct gui_window *win = NULL;
    char err[64];
    gui_window_open(&d, &win, err, sizeof(err));
    CHECK("stalled node starts under a headless window", node_start(&n, "stalled_recv", "stall_headless"));
    n.rpc->deadline_ms = 400;
    struct zw_result res;
    memset(&res, 0, sizeof(res));
    uint64_t t0 = real_ms();
    enum zw_err e = zw_query_run(n.rpc, ZW_Q_CHAIN, &res);
    uint64_t recv_ms = real_ms() - t0;
    uint16_t dead = 0;
    struct zw_blackhole *bh = zw_mock_blackhole_start(&dead);
    struct zw_endpoint ep = { .port = dead };
    struct zw_buf reply = {0};
    int status = 0;
    t0 = real_ms();
    enum zw_err c = bh ? zw_http_post(&ep, "{}", 2, &reply, 5000, &status, NULL, NULL) : ZW_ERR_IO;
    uint64_t connect_ms = real_ms() - t0;
    printf("    headless: receive deadline after %llu ms, connect cap after %llu ms\n",
           (unsigned long long)recv_ms, (unsigned long long)connect_ms);
    CHECK("[29] under the virtual clock a silent node still ends at its real deadline",
          e == ZW_ERR_TIMEOUT && recv_ms >= 300 && recv_ms < 1500);
#ifdef _WIN32
    /* Windows loopback connects run without SYN retransmission (platform_socket_connect_fail_fast),
     * so a full accept queue fails the connect at once instead of hanging to the cap: the
     * bound that matters, never later than the cap, is still asserted. */
    CHECK("[30] under the virtual clock a dead port ends no later than the real connect cap",
          (c == ZW_ERR_REFUSED || c == ZW_ERR_TIMEOUT) && connect_ms < 1500);
#else
    CHECK("[30] under the virtual clock a dead port still ends at the real connect cap",
          c == ZW_ERR_TIMEOUT && connect_ms >= 400 && connect_ms < 1500);
#endif
    zw_buf_free(&reply);
    zw_mock_blackhole_stop(bh);
    node_stop(&n);
    gui_window_close(win);
}

/* What watchdog_fired does to the model: unreachable on the worker's port, one
 * more failure, and a new generation so the stuck request's late reply is dropped. */
static void test_model_watchdog(void)
{
    struct zw_model m;
    zw_model_init(&m, ZW_PROFILE_AUTO);
    m.conn = ZW_CONN_ONLINE;
    uint32_t gen = m.generation;
    zw_model_watchdog(&m, 8023);
    struct zw_result late;
    memset(&late, 0, sizeof(late));
    late.generation = gen;
    late.kind = ZW_Q_CHAIN;
    late.chain.blocks = late.chain.headers = 5;
    CHECK("[29] the watchdog marks the node unreachable on its port, one more failure",
          m.conn == ZW_CONN_REFUSED && m.port == 8023 && m.fail_count == 1 && m.generation == gen + 1);
    CHECK("[29] a late reply of the stuck request is dropped", !zw_model_apply(&m, &late) &&
          m.conn == ZW_CONN_REFUSED && !m.have_chain);
    m.conn = ZW_CONN_AUTH;
    zw_model_watchdog(&m, 8023);
    CHECK("[29] an AUTH problem stays on screen through a watchdog", m.conn == ZW_CONN_AUTH && m.fail_count == 1);
    zw_model_free(&m);
}

static void test_busy_refusals(struct zw_model *m)
{
    m->conn = ZW_CONN_ONLINE;
    struct zw_result reply = {.kind = ZW_Q_CHAIN, .generation = m->generation, .err = ZW_ERR_REFUSED};
    CHECK("connection refusal is displayed immediately", zw_model_apply(m, &reply) &&
          m->conn == ZW_CONN_REFUSED && !m->node_busy);
    m->conn = ZW_CONN_ONLINE;
    reply.generation = m->generation;
    reply.err = ZW_ERR_AUTH;
    CHECK("authentication failure is displayed immediately", zw_model_apply(m, &reply) &&
          m->conn == ZW_CONN_AUTH && !m->node_busy);
}

static void test_busy_node(void)
{
    struct zw_model m;
    zw_model_init(&m, ZW_PROFILE_Z23);
    m.conn = ZW_CONN_ONLINE;
    m.have_wallet = m.have_chain = true;
    m.wallet = (struct zw_wallet){.known = true, .total = 12345};
    m.chain.blocks = 123;
    struct zw_result reply = {.kind = ZW_Q_CHAIN, .generation = m.generation, .err = ZW_ERR_TIMEOUT};
    char text[128];
    CHECK("one timeout keeps the connected node, height and known balance visible",
          zw_model_apply(&m, &reply) && m.node_busy && m.conn == ZW_CONN_ONLINE &&
          m.have_wallet && m.wallet.total == 12345 && m.chain.blocks == 123 && m.generation == reply.generation);
    zw_connect_text(&m, text, sizeof(text));
    CHECK("the first timeout shows a calm retry status", !strcmp(text, zw_node_busy_text));
    reply.err = ZW_OK;
    reply.chain = m.chain;
    CHECK("a successful retry clears the busy status", zw_model_apply(&m, &reply) &&
          !m.node_busy && m.conn == ZW_CONN_ONLINE);
    reply.err = ZW_ERR_TIMEOUT;
    CHECK("two consecutive timeouts retire the connection and keep the cached balance",
          zw_model_apply(&m, &reply) && m.node_busy && zw_model_apply(&m, &reply) &&
          m.conn == ZW_CONN_REFUSED && !m.node_busy && m.wallet_cached && m.wallet.total == 12345);
    test_busy_refusals(&m);
    zw_model_free(&m);
}

static void test_same_poll(void)
{
    struct zw_model m;
    zw_model_init(&m, ZW_PROFILE_Z23);
    const enum zw_query kinds[] = {ZW_Q_CHAIN, ZW_Q_WALLET, ZW_Q_NET, ZW_Q_INFO, ZW_Q_BALANCES};
    for (size_t i = 0; i < sizeof(kinds) / sizeof(kinds[0]); i++) {
        struct zw_result r = {.kind = kinds[i], .generation = m.generation, .err = ZW_OK};
        r.chain.blocks = 10;
        r.wallet = (struct zw_wallet){.known = true, .total = 12345, .lock_known = true};
        r.net.connections = 2;
        r.info.solps = 432;
        if (r.kind == ZW_Q_BALANCES) r.bal = calloc(1, sizeof(*r.bal));
        CHECK("the first routine poll value is published", zw_model_apply(&m, &r));
        if (r.kind == ZW_Q_BALANCES) r.bal = calloc(1, sizeof(*r.bal));
        CHECK("the same routine poll value does not dirty the model", !zw_model_apply(&m, &r));
    }
    zw_model_free(&m);
}

/* Coalescing, deterministically: the worker is held in a 400 ms getnetworkinfo, so
 * the first CHAIN enqueue is queued and the second finds it still pending. */
static void test_worker_coalescing(void)
{
    struct node n;
    hermetic_env();
    CHECK("slow node starts", node_start(&n, "slow_net", "slow"));
    struct gui_window_desc d = { .title_utf8 = "w", .width = 100, .height = 100, .surface = GUI_SURFACE_CPU,
                                 .backend = GUI_BACKEND_HEADLESS };
    struct gui_window *win = NULL;
    char err[64];
    gui_window_open(&d, &win, err, sizeof(err));
    struct zw_worker *w = zw_worker_start(win, &n.opt);
    zw_worker_enqueue(w, ZW_Q_NET, 0);
    for (int i = 0; i < 400 && zw_mock_request_count(n.mock) == 0; i++) {
        struct timespec ts = { 0, 5000000 };
        nanosleep(&ts, NULL); /* real-clock: polls a real loopback socket and worker thread, there is no fake-clock seam */
    }
    bool first = zw_worker_enqueue(w, ZW_Q_CHAIN, 0);
    bool again = zw_worker_enqueue(w, ZW_Q_CHAIN, 0);
    CHECK("the second enqueue of a pending kind is coalesced", first && !again);
    struct zw_result out[8];
    size_t got = 0;
    int chains = 0, nets = 0;
    for (int i = 0; i < 600 && (chains + nets < 2 || zw_worker_busy(w)); i++) {
        struct timespec ts = { 0, 5000000 };
        nanosleep(&ts, NULL); /* real-clock: polls a real loopback socket and worker thread, there is no fake-clock seam */
        size_t k = zw_worker_drain(w, out, 8);
        for (size_t j = 0; j < k; j++) {
            chains += out[j].kind == ZW_Q_CHAIN;
            nets += out[j].kind == ZW_Q_NET;
        }
        got += k;
    }
    CHECK("one result per kind, no duplicate CHAIN", got == 2 && chains == 1 && nets == 1);
    zw_worker_stop(w);
    gui_window_close(win);
    node_stop(&n);
}

/* Numbers from the node are untrusted: a double outside int64 and INT64_MIN must
 * neither be cast (undefined) nor negated (undefined). Run under UBSan too. */
static void test_hostile_numbers(void)
{
    struct node n;
    hermetic_env();
    CHECK("hostile-number node starts", node_start(&n, "hostile_numbers", "numbers"));
    struct zw_result res;
    memset(&res, 0, sizeof(res));
    enum zw_err e = zw_query_run(n.rpc, ZW_Q_CHAIN, &res);
    CHECK("1e300 block heights fall back to the default instead of being cast",
          e == ZW_OK && res.chain.blocks == 0 && res.chain.headers == 0);
    memset(&res, 0, sizeof(res));
    e = zw_query_run(n.rpc, ZW_Q_NET, &res);
    CHECK("1e300 connection counts fall back too", e == ZW_OK && res.net.connections == 0 && res.net.version == 0);
    memset(&res, 0, sizeof(res));
    e = zw_query_run(n.rpc, ZW_Q_INFO, &res);
    CHECK("a 1e300 network hash rate is not a number: no llround of it", e == ZW_OK && !res.info.has_solps && res.info.solps == 0);
    node_stop(&n);
    char buf[40];
    zw_fmt_int(INT64_MIN, buf, sizeof(buf));
    CHECK("INT64_MIN formats without negating it", !strcmp(buf, "-9,223,372,036,854,775,808"));
}

/* ---- model ---- */

static void test_model(void)
{
    uint32_t seq[7] = { zw_backoff_s(0), zw_backoff_s(1), zw_backoff_s(2), zw_backoff_s(3), zw_backoff_s(4),
                        zw_backoff_s(5), zw_backoff_s(50) };
    CHECK("backoff is 1,2,4,8,15 capped at 15", seq[0] == 1 && seq[1] == 1 && seq[2] == 2 && seq[3] == 4 &&
          seq[4] == 8 && seq[5] == 15 && seq[6] == 15);
    struct zw_model m;
    zw_model_init(&m, ZW_PROFILE_ZCLASSICD);
    char t[1600];
    zw_connect_text(&m, t, sizeof(t));
    CHECK("[21] before any result the screen says \"Looking for your node...\"", m.conn == ZW_CONN_STARTING &&
          !strcmp(t, "Looking for your node\xE2\x80\xA6") && !strstr(t, "Looked in"));
    struct zw_result r;
    memset(&r, 0, sizeof(r));
    r.generation = 7;
    CHECK("stale generation results are dropped", !zw_model_apply(&m, &r));
    memset(&r, 0, sizeof(r));
    r.err = ZW_ERR_SEARCHING;
    r.report.ntried = 1;
    snprintf(r.report.tried[0].path, sizeof(r.report.tried[0].path), "fixture-home/ZClassic");
    snprintf(r.report.tried[0].reason, sizeof(r.report.tried[0].reason), "no zclassic.conf");
    zw_model_apply(&m, &r);
    zw_connect_text(&m, t, sizeof(t));
    CHECK("[22] NOT_FOUND names the requested profile and lists path and reason", m.conn == ZW_CONN_NOT_FOUND &&
          starts(t, "Couldn't find a ZClassic node (zclassicd) on this computer.\n") &&
          strstr(t, "fixture-home/ZClassic \xE2\x80\x94 no zclassic.conf"));
    zw_model_init(&m, ZW_PROFILE_Z23);
    zw_model_apply(&m, &r);
    zw_connect_text(&m, t, sizeof(t));
    CHECK("[22] the Z23 profile says Z23 node", starts(t, "Couldn't find a Z23 node on this computer.\n"));
    zw_model_init(&m, ZW_PROFILE_RELEASE2);
    snprintf(r.report.tried[0].path, sizeof(r.report.tried[0].path), "fixture-home/ironwood-release2");
    snprintf(r.report.tried[0].reason, sizeof(r.report.tried[0].reason), "no .cookie");
    zw_model_apply(&m, &r);
    zw_connect_text(&m, t, sizeof(t));
    CHECK("Ironwood connection recovery retains the verified testnet selection",
          strstr(t, "private Ironwood testnet node") && strstr(t, "fixture-home/ironwood-release2") &&
          strstr(t, "no .cookie") && strstr(t, "--node=ironwood-testnet --datadir="));
    zw_model_free(&m);
}

static void sync_case(struct zw_model *m, int64_t blocks, int64_t headers, int64_t tip, bool ibd, int64_t peers,
                      int polls)
{
    zw_model_init(m, ZW_PROFILE_AUTO);
    m->conn = ZW_CONN_ONLINE;
    m->have_chain = m->have_net = true;
    m->chain = (struct zw_chain){ .blocks = blocks, .headers = headers, .tiptime = tip, .ibd = ibd };
    snprintf(m->chain.chain, sizeof(m->chain.chain), "main");
    m->net.connections = peers;
    m->peerless_polls = polls;
    m->ever_synced = true;
}

static bool banner_is(struct gui_ui *ui, const struct zw_model *m, const char *want)
{
    zw_home_publish(m, ui, NOW_S);
    bool ok = !strcmp(gui_ui_get(ui, "home.banner"), want);
    if (!ok) printf("    banner: %s\n", gui_ui_get(ui, "home.banner"));
    return ok;
}

static void test_sync_texts(void)
{
    struct gui_tree *t = gui_tree_new();
    struct gui_ui *ui = gui_ui_new(t);
    struct zw_model m;
    sync_case(&m, 1234567, 1234567, NOW_S - 16, false, 8, 0);
    zw_home_publish(&m, ui, NOW_S);
    CHECK("[6] quiet pill: dot, Synced, block, last block age, two spaces around each dot",
          zw_sync_classify(&m, NOW_S) == ZW_SYNC_SYNCED &&
          !strcmp(gui_ui_get(ui, "home.pill"), "\xE2\x97\x8F\xC2\xA0\xC2\xA0Synced  \xC2\xB7  block 1,234,567  \xC2\xB7  last block 16 s ago"));
    m.conn = ZW_CONN_REFUSED;
    CHECK("[20] connecting", banner_is(ui, &m, "Connecting to your ZClassic node\xE2\x80\xA6"));
    sync_case(&m, 1100000, 1234567, NOW_S - 30 * 86400, true, 8, 0);
    CHECK("[20] syncing with a height", banner_is(ui, &m, "Syncing blockchain\nValidated block 1,100,000 \xC2\xB7 30 days behind"));
    sync_case(&m, 0, 0, 0, true, 8, 0);
    CHECK("[20] syncing with no height", banner_is(ui, &m, "Syncing blockchain \xE2\x80\x94 finding the latest blocks\xE2\x80\xA6"));
    sync_case(&m, 1234567, 1234567, NOW_S - 3 * 3600, false, 8, 0);
    CHECK("[20] stale tip", banner_is(ui, &m, "Waiting for new blocks\nLast block 3 h ago \xE2\x80\x94 if this stays, check your computer's date and time"));
    sync_case(&m, 1234567, 1234567, NOW_S - 600, false, 0, 3);
    CHECK("[20] peerless", banner_is(ui, &m, "Connecting to the ZClassic network\xE2\x80\xA6 no peers yet\nYour wallet is at block 1,234,567 (newest block 10 min old)."));
    m.peerless_polls = 36;
    CHECK("[20] peerless after 36 polls", banner_is(ui, &m, "Still no connection to the ZClassic network \xE2\x80\x94 please check your internet connection and firewall.\nYour wallet is at block 1,234,567 (newest block 10 min old)."));
    sync_case(&m, 1234567, 1234567, NOW_S + 5 * 3600, false, 8, 0);
    CHECK("[20] clock skew", banner_is(ui, &m, "Your computer's date or time looks wrong\nWallet is up to date at block 1,234,567, but block times look off. Please correct the clock in your system settings."));
    gui_ui_free(ui);
    gui_tree_free(t);
}

static void test_worker(void)
{
    struct node n;
    hermetic_env();
    CHECK("worker node starts", node_start(&n, "home_synced", "worker"));
    struct gui_window_desc d = { .title_utf8 = "w", .width = 100, .height = 100, .surface = GUI_SURFACE_CPU,
                                 .backend = GUI_BACKEND_HEADLESS };
    struct gui_window *win = NULL;
    char err[64];
    gui_window_open(&d, &win, err, sizeof(err));
    struct zw_worker *w = zw_worker_start(win, &n.opt);
    bool first = zw_worker_enqueue(w, ZW_Q_CHAIN, 0);
    zw_worker_enqueue(w, ZW_Q_BALANCES, 0);
    struct zw_result *out = calloc(8, sizeof(*out));
    size_t got = 0;
    for (int i = 0; out && i < 400 && got < 2; i++) {
        struct gui_event ev;
        gui_window_wait(win, 0, &ev);
        struct timespec ts = { 0, 5000000 };
        nanosleep(&ts, NULL); /* real-clock: polls a real loopback socket and worker thread, there is no fake-clock seam */
        got += zw_worker_drain(w, out + got, 8 - got);
    }
    CHECK("the worker answers queued jobs", got >= 2 && out[0].err == ZW_OK);
    CHECK("an idle worker accepts a queued job", first);
    for (size_t i = 0; i < got; i++) zw_result_release(&out[i]);
    free(out);
    zw_worker_stop(w);
    gui_window_close(win);
    node_stop(&n);
}

/* ---- screens: build from fixture replies, lay out headless ---- */

struct scene {
    struct zw_model m;
    struct gui_window *win;
    struct gui_tree *t;
    struct gui_ui *ui;
    bool built;
};

static void model_from(struct zw_model *m, const char *scenario, const char *tag, enum zw_profile p)
{
    struct node n;
    zw_model_init(m, p);
    if (!scenario) {
        struct zw_options none = { .datadir = TMP "/missing_datadir", .profile = p };
        struct zw_rpc *r = calloc(1, sizeof(*r));
        struct zw_result res;
        memset(&res, 0, sizeof(res));
        if (r) { r->opt = &none; zw_query_run(r, ZW_Q_CHAIN, &res); zw_model_apply(m, &res); free(r); }
        return;
    }
    if (!node_start(&n, scenario, tag)) return;
    for (enum zw_query q = 0; q < ZW_Q_COUNT; q++) {
        struct zw_result res;
        memset(&res, 0, sizeof(res));
        zw_query_run(n.rpc, q, &res);
        zw_model_apply(m, &res);
    }
    node_stop(&n);
    m->port = 18232; /* the mock binds a random port; goldens must not show it */
    m->last_update_s = NOW_S;
}

static void scene_render(struct scene *s, size_t screen, int32_t w, int32_t h, float scale)
{
    if (!s->win) {
        struct gui_window_desc d = { .title_utf8 = "t", .width = w, .height = h, .surface = GUI_SURFACE_CPU,
                                     .backend = GUI_BACKEND_HEADLESS };
        char err[64];
        gui_window_open(&d, &s->win, err, sizeof(err));
        s->t = gui_tree_new();
        s->ui = gui_ui_new(s->t);
        gui_ui_set_window(s->ui, s->win);
        zw_home_sources(s->ui, &s->m);
    }
    gui_headless_set_size(s->win, (int32_t)((float)w * scale), (int32_t)((float)h * scale), scale);
    gui_ui_set_scale(s->ui, scale);
    s->m.now_s = NOW_S;
    s->m.narrow = w - 204 - 40 < 820;
    zw_shell_build(s->t, &s->m, screen);
    char terr[96] = "";
    s->built = gui_tree_end(s->t, terr, sizeof(terr));
    if (!s->built) printf("    tree: %s\n", terr);
    gui_ui_rebind(s->ui);
    zw_model_publish(&s->m, s->ui, NOW_S);
    int32_t pw, ph;
    gui_window_size(s->win, &pw, &ph, NULL);
    gui_ui_layout(s->ui, pw, ph);
    struct gui_cpu_frame f;
    gui_cpu_acquire(s->win, &f);
    struct gui_surface surf = gui_surface_from_frame(&f);
    gui_ui_paint(s->ui, &surf, NULL, 0);
}

static void scene_free(struct scene *s)
{
    gui_ui_free(s->ui);
    gui_tree_free(s->t);
    gui_window_close(s->win);
    zw_model_free(&s->m);
}

static const struct gui_node *node_of(const struct scene *s, const char *id)
{
    int at = gui_tree_find(s->t, id);
    return at < 0 ? NULL : &s->t->nodes[at];
}

static bool frame_is(const struct scene *s, const char *id, int32_t x, int32_t y, int32_t w, int32_t h)
{
    const struct gui_node *n = node_of(s, id);
    bool ok = n && (x < 0 || n->frame.x == x) && (y < 0 || n->frame.y == y) && (w < 0 || n->frame.w == w) &&
              (h < 0 || n->frame.h == h);
    if (!ok && n) printf("    %s frame %d %d %d %d\n", id, n->frame.x, n->frame.y, n->frame.w, n->frame.h);
    return ok;
}

static bool style_is(const struct scene *s, const char *id, enum gui_style st)
{
    const struct gui_node *n = node_of(s, id);
    return n && n->style == st;
}

static int checked_items(const struct scene *s)
{
    int active = 0;
    for (size_t i = 0; i < ZW_SCREEN_COUNT; i++) {
        char id[32];
        snprintf(id, sizeof(id), "nav_%s", zw_screens[i].name);
        const struct gui_node *n = node_of(s, id);
        if (n) active += n->style == GS_NAV_ITEM_ACTIVE || n->style == GS_NAV_ADV_ACTIVE;
    }
    return active;
}

static void names_fetch(struct node *n, struct scene *s, enum zw_query q)
{
    struct zw_result r = {.generation = s->m.generation};
    zw_query_run(n->rpc, q, &r);
    zw_model_apply(&s->m, &r);
}

static bool names_status_is(const struct scene *s, const char *text)
{
    const struct gui_node *n = node_of(s, "names_status");
    return n && !strcmp(gui_tree_text(s->t, n), text);
}

static bool name_cell_is(const struct scene *s, size_t col, const char *want)
{
    const struct gui_table_source *src = gui_ui_source(s->ui, "names.owned");
    enum gui_style style;
    char buf[160];
    return src && src->rows(src->ctx) == 1 && src->cell(src->ctx, 0, col, buf, sizeof(buf), &style) && !strcmp(buf, want);
}

static void write_owned_name(struct node *n, const char *target, const char *height)
{
    char buf[192];
    snprintf(buf, sizeof(buf), "[{\"name\":\"z23-parity\",\"type\":\"t-address\",\"value\":\"%s\",\"registeredheight\":%s}]",
             target, height);
    write_file(n->dir, "znam_listmine.json", buf);
}

static void test_owned_names(struct node *n, struct scene *s)
{
    write_owned_name(n, "old\\ntarget", "2147483647");
    names_fetch(n, s, ZW_Q_NAMES);
    scene_render(s, ZW_SCREEN_NAMES, 900, 600, 1.0f);
    CHECK("Names shows the name, sanitized target, type and maximum height", node_of(s, "names_table") &&
          name_cell_is(s, 0, "@z23-parity") && name_cell_is(s, 1, "old target") &&
          name_cell_is(s, 2, "t-address") && name_cell_is(s, 3, "2147483647"));
    write_owned_name(n, "new-target", "0");
    names_fetch(n, s, ZW_Q_NAMES);
    CHECK("the new target and height replace the old record", name_cell_is(s, 1, "new-target") && name_cell_is(s, 3, "0"));

    static const char *const invalid_heights[] = { "1.9", "2147483648", "-1", "\"102\"", "null" };
    for (size_t i = 0; i < sizeof(invalid_heights) / sizeof(invalid_heights[0]); i++) {
        write_owned_name(n, "bad-height", invalid_heights[i]);
        names_fetch(n, s, ZW_Q_NAMES);
        CHECK("an invalid registration height clears the rows", s->m.names_failed && s->m.name_rows.type == JSON_NULL);
    }
    write_file(n->dir, "znam_listmine.json", "[{\"name\":\"z23-parity\",\"type\":\"t-address\",\"value\":42,\"registeredheight\":102}]");
    names_fetch(n, s, ZW_Q_NAMES);
    scene_render(s, ZW_SCREEN_NAMES, 900, 600, 1.0f);
    CHECK("malformed rows show a read error without changing the connection",
          names_status_is(s, "Could not read the wallet's names.") && s->m.conn == ZW_CONN_ONLINE);
}

static void test_names_offline(struct node *n, struct scene *s)
{
    write_owned_name(n, "target", "102");
    names_fetch(n, s, ZW_Q_NAMES);
    struct zw_result late = {.generation = s->m.generation};
    zw_query_run(n->rpc, ZW_Q_NAMES, &late);
    CHECK("an owned list is in flight at disconnect", late.name_rows.num_children == 1);
    s->m.have_wallet = true;
    s->m.wallet.spendable = 102;
    struct zw_result offline = {.generation = s->m.generation, .kind = ZW_Q_CHAIN, .err = ZW_ERR_REFUSED, .port = s->m.port};
    zw_model_apply(&s->m, &offline);
    scene_render(s, ZW_SCREEN_NAMES, 900, 600, 1.0f);
    CHECK("offline handover drops Names and preserves cached wallet data", !node_of(s, "nav_names") &&
          !node_of(s, "names_table") && s->m.name_rows.type == JSON_NULL && !s->m.info.names_enabled &&
          s->m.conn == ZW_CONN_REFUSED && s->m.wallet_cached && s->m.wallet.spendable == 102);
    CHECK("a late owned list is released after handover", !zw_model_apply(&s->m, &late) && !late.name_rows.children);
}

static void test_names_rail(void)
{
    struct node n;
    if (!legacy_start(&n, NULL, "names_rail", "rpcuser=namesuser\nrpcpassword=namesfixturesecret\n", "namesuser:namesfixturesecret")) {
        CHECK("Names fixture starts", false);
        return;
    }
    struct scene s = {0};
    struct gui_table_source source;
    zw_model_init(&s.m, ZW_PROFILE_ZCLASSICD);
    write_file(n.dir, "getblockchaininfo.json", "{\"chain\":\"main\",\"blocks\":103}");
    write_file(n.dir, "getinfo.json", "{\"version\":2010214}");
    write_file(n.dir, "getnetworksolps.json", "0");
    write_file(n.dir, "znam_getindexinfo.json", "{\"enabled\":false}");
    names_fetch(&n, &s, ZW_Q_CHAIN);
    names_fetch(&n, &s, ZW_Q_INFO);
    scene_render(&s, ZW_SCREEN_NAMES, 900, 600, 1.0f);
    zw_names_source(s.ui, &source, &s.m);
    CHECK("a disabled index hides Names and falls back to Home", !node_of(&s, "nav_names") &&
          style_is(&s, "nav_home", GS_NAV_ITEM_ACTIVE) && !zw_mock_calls(n.mock, "znam_listmine"));
    write_file(n.dir, "znam_getindexinfo.json", "{\"enabled\":true,\"synced\":false}");
    names_fetch(&n, &s, ZW_Q_INFO);
    names_fetch(&n, &s, ZW_Q_NAMES);
    scene_render(&s, ZW_SCREEN_NAMES, 900, 600, 1.0f);
    CHECK("a syncing index shows Names and waits to list", style_is(&s, "nav_names", GS_NAV_ITEM_ACTIVE) &&
          names_status_is(&s, "The name index is syncing.") && !zw_mock_calls(n.mock, "znam_listmine"));
    write_file(n.dir, "znam_getindexinfo.json", "{\"enabled\":true,\"synced\":true}");
    write_file(n.dir, "znam_listmine.json", "[]");
    names_fetch(&n, &s, ZW_Q_NAMES);
    scene_render(&s, ZW_SCREEN_NAMES, 900, 600, 1.0f);
    CHECK("an indexed wallet with no records shows the empty state", names_status_is(&s, "This wallet owns no names."));
    test_owned_names(&n, &s);
    test_names_offline(&n, &s);
    write_file(n.dir, "znam_getindexinfo.json", "{\"enabled\":\"true\",\"synced\":true}");
    names_fetch(&n, &s, ZW_Q_INFO);
    scene_render(&s, ZW_SCREEN_HOME, 900, 600, 1.0f);
    CHECK("an enabled flag of the wrong type hides Names", s.m.conn == ZW_CONN_ONLINE && !node_of(&s, "nav_names"));
    scene_free(&s);
    node_stop(&n);
}

static bool brand_ok(const struct scene *s)
{
    const struct gui_node *name = node_of(s, "nav_brand_name"), *sub = node_of(s, "nav_brand_sub");
    return name && sub && !strcmp(gui_tree_text(s->t, name), "ZClassic") &&
           !strcmp(gui_tree_text(s->t, sub), "Your money.") && name->style == GS_BRAND_NAME &&
           sub->style == GS_BRAND_SUB && style_is(s, "nav_brand_mark", GS_ICON_OK);
}

static void test_shell_rail_bottom(const struct scene *s, int32_t bottom)
{
    const struct gui_node *node = node_of(s, "nav_advanced");
    CHECK("[2] Node is 36 high in the bottom group, 12 above the rail pad",
          node && !strcmp(gui_tree_text(s->t, node), "Node") && !node_of(s, "nav_backup") &&
          frame_is(s, "nav_net_toggle", 12, bottom - 12 - 188, 180, 36) &&
          frame_is(s, "nav_book", 12, bottom - 12 - 150, 180, 36) &&
          frame_is(s, "nav_settings", 12, bottom - 12 - 112, 180, 36) &&
          frame_is(s, "nav_advanced", 12, bottom - 12 - 74, 180, 36) &&
          frame_is(s, "nav_more", 12, bottom - 12 - 36, 180, 36));
    CHECK("[3] exactly one rail item is checked (Home)", checked_items(s) == 1 &&
          style_is(s, "nav_home", GS_NAV_ITEM_ACTIVE) && gui_theme(GS_NAV_ITEM_ACTIVE)->bg == 0x0f2218 &&
          gui_theme(GS_NAV_ITEM_ACTIVE)->border == 0);
}

static void test_shell_rail(const struct scene *s)
{
    const struct gui_node *rail = node_of(s, "rail");
    CHECK("[2] rail 204 wide, #080a09 with a #161b18 border, no menu bar", rail && rail->frame.w == 204 &&
          rail->frame.y == 0 && !node_of(s, "menubar") &&
          gui_theme(GS_RAIL)->bg == 0x080a09 && gui_theme(GS_RAIL)->border == 0x161b18);
    int32_t top = rail ? rail->frame.y : 0, bottom = rail ? rail->frame.y + rail->frame.h : 0;
    CHECK("[2] brand mark and ZClassic / Your money. head the rail",
          frame_is(s, "nav_brand", 12, top + 12, 180, 52) && frame_is(s, "nav_brand_mark", 18, top + 21, 34, 34) &&
          brand_ok(s));
    CHECK("[2] primary items 180x42 at pitch 46",
          frame_is(s, "nav_home", 12, top + 66, 180, 42) && frame_is(s, "nav_send", 12, top + 112, 180, 42) &&
          frame_is(s, "nav_receive", 12, top + 158, 180, 42) && frame_is(s, "nav_activity", 12, top + 204, 180, 42));
    test_shell_rail_bottom(s, bottom);
}

static void test_shell(void)
{
    struct scene s = {0};
    model_from(&s.m, "home_synced", "shell", ZW_PROFILE_AUTO);
    scene_render(&s, ZW_SCREEN_HOME, 1100, 720, 1.0f);
    CHECK("[1] frameless shell: rail and page start at y = 0", s.built && !node_of(&s, "menubar") &&
          frame_is(&s, "rail", 0, 0, 204, 690));
    test_shell_rail(&s);
    const struct gui_node *icon = node_of(&s, "status_icon");
    CHECK("[4] status bar 30 high with \"Connected (1,234,567)\" and a 16x16 tick",
          frame_is(&s, "statusbar", 0, 690, 1100, 30) && !strcmp(gui_ui_get(s.ui, "status.label"), "Connected (1,234,567)") &&
          icon && icon->style == GS_ICON_OK && icon->frame.w == 16 && icon->frame.h == 16);
    scene_render(&s, ZW_SCREEN_SEND, 1100, 720, 1.0f);
    CHECK("[3] the check follows the page; Send is a Coming soon stub", style_is(&s, "nav_send", GS_NAV_ITEM_ACTIVE) &&
          style_is(&s, "nav_home", GS_NAV_ITEM) && node_of(&s, "s_soon"));
    scene_free(&s);
}

static bool hero_ok(const struct scene *s)
{
    const struct gui_node *sum = node_of(s, "h_summary"), *cap = node_of(s, "h_hero_caption");
    if (!sum || !cap || node_of(s, "h_summary_title")) return false;
    return sum->style == GS_PAGE && !strcmp(gui_tree_text(s->t, cap), "Private balance") &&
           style_is(s, "h_hero", GS_HERO_CARD) && style_is(s, "h_hero_amount", GS_HERO_AMOUNT_OK) &&
           gui_theme(GS_HERO_AMOUNT_OK)->fg == 0x5fd38d && gui_theme(GS_HERO_CARD)->radius == 18;
}

static bool actions_ok(const struct scene *s)
{
    const struct gui_node *send = node_of(s, "h_send"), *recv = node_of(s, "h_receive"), *hero = node_of(s, "h_hero");
    if (!send || !recv || !hero) return false;
    return send->style == GS_BUTTON_PRIMARY && recv->style == GS_BUTTON_SECONDARY && send->frame.h == 46 &&
           recv->frame.h == 46 && recv->frame.x - (send->frame.x + send->frame.w) == 10 &&
           abs(send->frame.w - recv->frame.w) <= 1 && send->frame.y - (hero->frame.y + hero->frame.h) == 12;
}

static bool table_ok(const struct scene *s)
{
    const struct gui_node *tbl = node_of(s, "h_balances");
    const struct gui_table_source *src = gui_ui_source(s->ui, "home.balances");
    char c0[256], c1[64];
    enum gui_style s0 = GS_BODY, s1 = GS_BODY;
    if (!tbl || !src || tbl->ncols != 2 || src->rows(src->ctx) != 2) return false;
    if (!src->cell(src->ctx, 0, 0, c0, sizeof(c0), &s0) || !src->cell(src->ctx, 0, 1, c1, sizeof(c1), &s1)) return false;
    return !strcmp(tbl->cols[0].label, "Address") && !tbl->cols[0].right && !strcmp(tbl->cols[1].label, "Amount") &&
           tbl->cols[1].right && !strcmp(c0, "Private\t" ZA) && s0 == GS_PILL_PRIVATE && !strcmp(c1, "10 ZCL") &&
           s1 == GS_AMOUNT_MONO;
}

static void test_home_synced(void)
{
    struct scene s = {0};
    model_from(&s.m, "home_synced", "hsync", ZW_PROFILE_AUTO);
    scene_render(&s, ZW_SCREEN_HOME, 1100, 720, 1.0f);
    CHECK("[7] borderless summary; hero caption, green amount and Total line", hero_ok(&s) &&
          !strcmp(gui_ui_get(s.ui, "home.private"), "12.5 ZCL") && !strcmp(gui_ui_get(s.ui, "home.total"), "Total: 12.5 ZCL"));
    CHECK("[10] Send primary, Receive secondary, 46 high, gap 10, equal widths, 12 below the hero", actions_ok(&s));
    CHECK("[12] Address Balances: Address centred / Amount right, pill + address, mono amount", table_ok(&s));
    CHECK("[11] no fix-it card without public funds", !node_of(&s, "h_fixit"));
    snprintf(s.m.chain.chain, sizeof(s.m.chain.chain), "ironwood");
    zw_home_publish(&s.m, s.ui, NOW_S);
    CHECK("Ironwood Home shows the network and the node's reported tip",
          strstr(gui_ui_get(s.ui, "home.pill"), "Ironwood testnet") &&
          strstr(gui_ui_get(s.ui, "home.pill"), "node tip 1,234,567"));
    s.m.chain.headers += 1000;
    zw_home_publish(&s.m, s.ui, NOW_S);
    CHECK("Ironwood catch-up shows node tip while headers are ahead",
          strstr(gui_ui_get(s.ui, "home.banner"), "Node tip 1,234,567"));
    scene_free(&s);
}

static void check_pool_summary(struct node *n, struct scene *s, const char *schema, const char *suffix,
                               const char *caption, const char *coverage)
{
    char body[512];
    snprintf(body, sizeof(body),
             "{\"schema\":\"%s\",\"spendable_zat\":0,\"spendable_total_zat\":0,\"unready_zat\":0,"
             "\"pending_zat\":500000000,\"public_zat\":100000000%s}", schema, suffix);
    write_file(n->dir, "walletsummary.json", body);
    struct zw_result r = {0};
    bool read = zw_query_run(n->rpc, ZW_Q_WALLET, &r) == ZW_OK;
    zw_model_apply(&s->m, &r);
    scene_render(s, ZW_SCREEN_HOME, 1100, 720, 1.0f);
    CHECK("Home preserves the five reported private coins and labels their scope",
          read && s->built && !strcmp(gui_ui_get(s->ui, "home.private"), "5 ZCT") &&
          !strcmp(gui_ui_get(s->ui, "home.caption"), caption));
    CHECK("Home displays Ironwood coverage from the exact Ironwood testnet reply",
          node_of(s, "h_ironwood_coverage") && strstr(gui_ui_get(s->ui, "home.ironwood_coverage"), coverage));
}

static void check_zero_sapling(struct node *n, struct scene *s)
{
    write_file(n->dir, "walletsummary.json",
               "{\"schema\":\"zcl.wallet_summary.v1\",\"spendable_zat\":0,\"spendable_total_zat\":0,"
               "\"pending_zat\":0,\"unready_zat\":0,\"public_zat\":0,\"ironwood_ownership_observed\":false}");
    struct zw_result r = {0};
    bool read = zw_query_run(n->rpc, ZW_Q_WALLET, &r) == ZW_OK;
    zw_model_apply(&s->m, &r);
    scene_render(s, ZW_SCREEN_HOME, 1100, 720, 1.0f);
    CHECK("zero known Sapling keeps Ironwood unavailable and does not claim an empty wallet",
          read && !strcmp(gui_ui_get(s->ui, "home.caption"), "SAPLING BALANCE") &&
          !strcmp(gui_ui_get(s->ui, "home.private"), "0 ZCT") && !node_of(s, "h_hero_helper") &&
          strstr(gui_ui_get(s->ui, "home.ironwood_coverage"), "Ironwood balance unavailable"));
}

static void test_pool_reports(struct node *n, struct scene *s)
{
    const char *schema = "zcl.wallet_summary.v1";
    const char *unobserved = ",\"ironwood_ownership_observed\":false";
    const char *unknown = "not reported pool coverage";
    check_zero_sapling(n, s);
    check_pool_summary(n, s, schema, unobserved, "SAPLING BALANCE", "Ironwood balance unavailable");
    CHECK("Ironwood testnet subtotal includes Sapling and public funds",
          !strcmp(gui_ui_get(s->ui, "home.total"), "Sapling + public: 6 ZCT"));
    check_pool_summary(n, s, schema, "", "REPORTED PRIVATE BALANCE", unknown);
    check_pool_summary(n, s, schema, ",\"ironwood_ownership_observed\":0", "REPORTED PRIVATE BALANCE", unknown);
    check_pool_summary(n, s, "other", unobserved, "REPORTED PRIVATE BALANCE", unknown);
    check_pool_summary(n, s, schema, ",\"ironwood_ownership_observed\":true", "REPORTED PRIVATE BALANCE",
                       "Separate pool balances unavailable");
    CHECK("Ironwood testnet combined report has a scoped subtotal",
          !strcmp(gui_ui_get(s->ui, "home.total"), "Reported total: 6 ZCT"));
    uint64_t release_key = zw_structure_key(&s->m, ZW_SCREEN_HOME);
    snprintf(s->m.chain.chain, sizeof(s->m.chain.chain), "ironwood");
    CHECK("Home tree shape changes between the two reported Ironwood chains",
          release_key != zw_structure_key(&s->m, ZW_SCREEN_HOME));
    scene_render(s, ZW_SCREEN_HOME, 1100, 720, 1.0f);
    CHECK("original Ironwood retains its private balance presentation",
          !node_of(s, "h_ironwood_coverage") && !strcmp(gui_ui_get(s->ui, "home.caption"), "Private balance"));
}

static void check_genesis_wallet(struct node *n, struct scene *s)
{
    struct zw_result r = {.generation = s->m.generation};
    write_file(n->dir, "getblockchaininfo.json", "{\"chain\":\"ironwood-rel2\",\"blocks\":0,\"headers\":0}");
    write_file(n->dir, "walletsummary.err", "\"Chain tip unknown\"");
    bool genesis = zw_query_run(n->rpc, ZW_Q_CHAIN, &r) == ZW_OK;
    zw_model_apply(&s->m, &r);
    r.generation = s->m.generation;
    bool unavailable = zw_query_run(n->rpc, ZW_Q_WALLET, &r) == ZW_ERR_RPC;
    zw_model_apply(&s->m, &r);
    scene_render(s, ZW_SCREEN_HOME, 1100, 720, 1.0f);
    CHECK("native Ironwood genesis error explains the unavailable balance on Home",
          genesis && unavailable && !s->m.wallet.known && node_of(s, "h_hero_qualifier") &&
          strstr(gui_ui_get(s->ui, "home.qualifier"), "at genesis") &&
          !strcmp(gui_ui_get(s->ui, "home.total"), "Wallet balance unavailable"));
    remove_file(n->dir, "walletsummary.err");
    write_file(n->dir, "getblockchaininfo.json", "{\"chain\":\"ironwood-rel2\",\"blocks\":0.5}");
    bool fractional = zw_query_run(n->rpc, ZW_Q_CHAIN, &r) == ZW_OK;
    zw_model_apply(&s->m, &r);
    scene_render(s, ZW_SCREEN_HOME, 1100, 720, 1.0f);
    CHECK("a fractional height cannot identify the private genesis",
          fractional && !s->m.chain.reports_genesis &&
          !strstr(gui_ui_get(s->ui, "home.qualifier"), "genesis"));
}

/* A standard Z23 endpoint reports the Release2 chain in its normal RPC reply. */
static void test_release2_home(void)
{
    struct node n;
    if (!node_start(&n, NULL, "reported_release2")) {
        CHECK("Ironwood testnet fixture starts", false);
        node_stop(&n);
        return;
    }
    n.opt.profile = ZW_PROFILE_Z23;
    remove_file(n.dir, "walletsummary.err");
    write_file(n.dir, "getblockchaininfo.json",
               "{\"chain\":\"ironwood-rel2\",\"blocks\":107,\"headers\":112,\"tiptime\":1700000000}");
    write_file(n.dir, "walletsummary.json",
               "{\"schema\":\"zcl.wallet_summary.v1\",\"spendable_zat\":0,\"spendable_total_zat\":0,\"unready_zat\":0,"
               "\"pending_zat\":500000000,\"sending_zat\":0,\"public_zat\":100000000}");
    struct scene s = {0};
    zw_model_init(&s.m, ZW_PROFILE_Z23);
    struct zw_result r = {0};
    bool chain_ok = zw_query_run(n.rpc, ZW_Q_CHAIN, &r) == ZW_OK;
    zw_model_apply(&s.m, &r);
    bool wallet_ok = zw_query_run(n.rpc, ZW_Q_WALLET, &r) == ZW_OK;
    zw_model_apply(&s.m, &r);
    scene_render(&s, ZW_SCREEN_HOME, 1100, 720, 1.0f);
    CHECK("ordinary Z23 preserves the Ironwood testnet network ID and endpoint",
          chain_ok && wallet_ok && !s.m.testnet && s.m.port == n.port &&
          s.m.profile == ZW_PROFILE_Z23 && !strcmp(s.m.chain.chain, "ironwood-rel2") && !zw_ironwood_chain(&s.m));
    CHECK("Ironwood testnet Home labels the node tip and reported ZCT while catching up",
          strstr(gui_ui_get(s.ui, "home.pill"), "Ironwood testnet") &&
          strstr(gui_ui_get(s.ui, "home.banner"), "Node tip 107") &&
          !strcmp(gui_ui_get(s.ui, "home.private"), "5 ZCT"));
    struct zw_send_env env = {.m = &s.m};
    CHECK("Ironwood testnet Home shows public notice and allows Shield my funds",
          node_of(&s, "h_fixit_text") && node_of(&s, "h_shield") &&
          zw_send_home_shield(NULL, &env, NULL) == ZW_SHIELD_WAIT);
    snprintf(s.m.rcv.fresh_z, sizeof(s.m.rcv.fresh_z), "%s", SEND_Z0);
    scene_render(&s, ZW_SCREEN_RECEIVE, 1100, 720, 1.0f);
    CHECK("Ironwood testnet Receive withholds a foreign mainnet Sapling address",
          !strcmp(gui_ui_get(s.ui, "receive.address"), ""));
    test_pool_reports(&n, &s);
    check_genesis_wallet(&n, &s);
    scene_free(&s);
    node_stop(&n);
}

static void test_ironwood_application_status(void)
{
    static const struct { const char *chain, *field; bool held; } cases[] = {
        {"ironwood-rel2", ",\"ironwood_block_application\":\"held\"", true},
        {"ironwood-rel2", ",\"ironwood_block_application\":\"rehearsal\"", false},
        {"ironwood-rel2", "", false},
        {"ironwood-rel2", ",\"ironwood_block_application\":true", false},
        {"main", ",\"ironwood_block_application\":\"held\"", false},
    };
    struct scene s = {0};
    struct node n;
    if (!node_start(&n, NULL, "ironwood_hold")) {
        CHECK("Ironwood block application fixture starts", false);
        node_stop(&n);
        return;
    }
    zw_model_init(&s.m, ZW_PROFILE_Z23);
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        char body[192];
        snprintf(body, sizeof(body), "{\"chain\":\"%s\",\"blocks\":0,\"headers\":3%s}",
                 cases[i].chain, cases[i].field);
        write_file(n.dir, "getblockchaininfo.json", body);
        struct zw_result r = {.generation = s.m.generation};
        bool ok = zw_query_run(n.rpc, ZW_Q_CHAIN, &r) == ZW_OK;
        zw_model_apply(&s.m, &r);
        s.m.have_wallet = s.m.wallet.known = true;
        scene_render(&s, ZW_SCREEN_HOME, 1100, 720, 1.0f);
        CHECK("only an explicit Ironwood hold replaces the sync banner and progress bar",
              ok && (strstr(gui_ui_get(s.ui, "home.banner"), "cannot apply blocks") != NULL) == cases[i].held &&
              (node_of(&s, "h_sync_bar") != NULL) != cases[i].held);
        CHECK("the wallet status bar identifies a held Ironwood profile",
              (strstr(gui_ui_get(s.ui, "status.label"), "on hold") != NULL) == cases[i].held);
        CHECK("a held wallet balance is labeled as the last reported value",
              (strstr(gui_ui_get(s.ui, "home.qualifier"), "last balance reported") != NULL) == cases[i].held);
    }
    scene_free(&s);
    node_stop(&n);
}

static bool request_has_unit(struct scene *s, const char *expected)
{
    s->m.rcv.transparent = true;
    s->m.rcv.transparent_confirmed = true;
    const char *address = !strcmp(s->m.chain.chain, "main") ? "t1KRqwQhktLV4BjbNLiuH6pb3AMoszZKcQB" :
                                                              "tmLRMgaNqwsNhJcQ725cbgiGr2HJ5FSnqV5";
    snprintf(s->m.rcv.transparent_address, sizeof(s->m.rcv.transparent_address), "%s", address);
    zw_shell_build(s->t, &s->m, ZW_SCREEN_RECEIVE);
    int at = gui_tree_find(s->t, "r_amount");
    return expected ? at >= 0 && !strcmp(gui_tree_text(s->t, &s->t->nodes[at]), expected) : at < 0;
}

static void test_reported_coin_units(void)
{
    static const struct { const char *chain, *amount; bool locator_testnet; const char *request; } cases[] = {
        {"main", "12.5 ZCL", true, "Request amount (ZCL)"}, {"regtest", "12.5 ZCL", true, "Request amount (ZCL)"},
        {"test", "12.5 ZCT", false, "Request amount (ZCT)"}, {"ironwood", "12.5 ZCT", false, NULL}
    };
    struct scene s = {0};
    model_from(&s.m, "home_synced", "reported_units", ZW_PROFILE_AUTO);
    scene_render(&s, ZW_SCREEN_HOME, 1100, 720, 1.0f);
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        s.m.conn = ZW_CONN_ONLINE;
        s.m.testnet = cases[i].locator_testnet;
        s.m.chain.chain[0] = 0;
        zw_home_publish(&s.m, s.ui, NOW_S);
        CHECK("balances use the configured denomination before chain identity arrives",
              !strcmp(gui_ui_get(s.ui, "home.private"), s.m.testnet ? "12.5 ZCT" : "12.5 ZCL"));
        uint64_t before = zw_structure_key(&s.m, ZW_SCREEN_SEND);
        struct zw_result r = {.kind = ZW_Q_CHAIN, .generation = s.m.generation, .port = s.m.port,
                              .profile = s.m.profile, .testnet = s.m.testnet, .chain = s.m.chain};
        snprintf(r.datadir, sizeof(r.datadir), "%s", s.m.datadir);
        snprintf(r.chain.chain, sizeof(r.chain.chain), "%s", cases[i].chain);
        zw_model_apply(&s.m, &r);
        zw_home_publish(&s.m, s.ui, NOW_S);
        CHECK("reported chain repaints funded amounts and static units, preserving the endpoint",
              s.m.testnet == cases[i].locator_testnet && before != zw_structure_key(&s.m, ZW_SCREEN_SEND) &&
              !strcmp(gui_ui_get(s.ui, "home.private"), cases[i].amount));
        CHECK("Receive requests use the reported denomination on supported networks", request_has_unit(&s, cases[i].request));
        s.m.conn = ZW_CONN_REFUSED;
        zw_home_publish(&s.m, s.ui, NOW_S);
        CHECK("cached balance keeps its reported denomination during a disconnect",
              !strcmp(gui_ui_get(s.ui, "home.private"), cases[i].amount));
    }
    s.m.conn = ZW_CONN_ONLINE;
    s.m.requested = ZW_PROFILE_RELEASE2;
    snprintf(s.m.chain.chain, sizeof(s.m.chain.chain), "ironwood-rel2");
    CHECK("the explicit Release2 chooser uses test units and shows ZCT Receive request controls",
          zw_test_coin_units(&s.m) && request_has_unit(&s, "Request amount (ZCT)"));
    scene_free(&s);
}

static void test_home_public_funds(void)
{
    struct scene s = {0};
    model_from(&s.m, "home_public_funds", "hpub", ZW_PROFILE_AUTO);
    scene_render(&s, ZW_SCREEN_HOME, 1100, 720, 1.0f);
    CHECK("holds pending private value above the single-send limit",
          !strcmp(gui_ui_get(s.ui, "home.private"), "12.75 ZCL") &&
          !strcmp(gui_ui_get(s.ui, "home.send_limit"), "Single-send limit: 12.5 ZCL"));
    const struct gui_node *sh = node_of(&s, "h_shield");
    CHECK("[11] the amber card text and \"Shield my funds\"", node_of(&s, "h_fixit") && sh &&
          !strcmp(gui_tree_text(s.t, sh), "Shield my funds") &&
          !strcmp(gui_ui_get(s.ui, "home.fixit"), "3.4 ZCL is PUBLIC and visible to everyone."));
    snprintf(s.m.chain.chain, sizeof(s.m.chain.chain), "test");
    uint64_t before = zw_structure_key(&s.m, ZW_SCREEN_HOME);
    snprintf(s.m.chain.chain, sizeof(s.m.chain.chain), "ironwood");
    scene_render(&s, ZW_SCREEN_HOME, 1100, 720, 1.0f);
    CHECK("Ironwood retains the public balance notice and removes the Sapling deposit action",
          before != zw_structure_key(&s.m, ZW_SCREEN_HOME) && node_of(&s, "h_fixit_text") &&
          !node_of(&s, "h_shield"));
    scene_free(&s);
}

static bool qualifier_is(struct gui_ui *ui, const char *want)
{
    const char *got = gui_ui_get(ui, "home.qualifier");
    if (strcmp(got, want)) printf("    home.qualifier: %s\n", got);
    return !strcmp(got, want);
}

static void test_home_states(void)
{
    struct scene s = {0};
    test_home_public_funds();
    model_from(&s.m, "home_empty", "hempty", ZW_PROFILE_AUTO);
    scene_render(&s, ZW_SCREEN_HOME, 1100, 720, 1.0f);
    const struct gui_node *helper = node_of(&s, "h_hero_helper");
    CHECK("[10] total 0: Receive is primary and the helper shows", style_is(&s, "h_receive", GS_BUTTON_PRIMARY) &&
          style_is(&s, "h_send", GS_BUTTON_SECONDARY) && helper &&
          !strcmp(gui_tree_text(s.t, helper), "Your private balance \xE2\x80\x94 receive ZCL to get started."));
    scene_free(&s);
    memset(&s, 0, sizeof(s));
    model_from(&s.m, "home_warming", "hwarm", ZW_PROFILE_AUTO);
    scene_render(&s, ZW_SCREEN_HOME, 1100, 720, 1.0f);
    CHECK("[15] syncing: grey hero and \"Updating... not final yet\"", style_is(&s, "h_hero_amount", GS_HERO_AMOUNT_WARM) &&
          !strcmp(gui_ui_get(s.ui, "home.qualifier"), "Updating\xE2\x80\xA6 not final yet") && node_of(&s, "h_banner"));
    s.m.conn = ZW_CONN_REFUSED;
    s.m.wallet_cached = true;
    zw_home_publish(&s.m, s.ui, s.m.now_s);
    CHECK("Lost node: the last reported balance is labeled as cached",
          qualifier_is(s.ui, "Last known balance from block 1,100,000 (116 days ago). Updates once connected."));
    scene_free(&s);
    memset(&s, 0, sizeof(s));
    model_from(&s.m, "home_unconfirmed", "hunc", ZW_PROFILE_AUTO);
    scene_render(&s, ZW_SCREEN_HOME, 1100, 720, 1.0f);
    const struct gui_table_source *src = gui_ui_source(s.ui, "home.balances");
    char cell[128];
    enum gui_style cs = GS_BODY;
    CHECK("[14] unconfirmed warning, the address amount tinted", node_of(&s, "h_unconfirmed") && src &&
          src->cell(src->ctx, 0, 1, cell, sizeof(cell), &cs) && cs == GS_WARN_TEXT && gui_theme(GS_WARN_TEXT)->fg == 0xf08a7e);
    scene_free(&s);
}

static void test_home_no_node(void)
{
    struct scene s = {0};
    hermetic_env();
    model_from(&s.m, NULL, "nonode", ZW_PROFILE_ZCLASSICD);
    scene_render(&s, ZW_SCREEN_HOME, 1100, 720, 1.0f);
    const char *text = gui_ui_get(s.ui, "connect.text");
    CHECK("[16] no node: hero \"--\", unavailable total, funds-not-affected qualifier, never 0 ZCL",
          !strcmp(gui_ui_get(s.ui, "home.private"), "\xE2\x80\x94") &&
          !strcmp(gui_ui_get(s.ui, "home.total"), "Balance unavailable until the node is connected") &&
          strstr(gui_ui_get(s.ui, "home.qualifier"), "Your funds are not affected.") &&
          !strstr(gui_ui_get(s.ui, "home.private"), "0 ZCL"));
    CHECK("[22] the Connect card lists the searched folder with its reason", node_of(&s, "c_retry") &&
          strstr(text, "Couldn't find a ZClassic node (zclassicd)") && strstr(text, "missing_datadir \xE2\x80\x94 not found"));
    const struct gui_node *icon = node_of(&s, "status_icon");
    CHECK("[4] no node: critical icon and \"No Connection\"", icon && icon->style == GS_ICON_CRIT &&
          !strcmp(gui_ui_get(s.ui, "status.label"), "No Connection"));
    s.m.conn = ZW_CONN_ONLINE;
    s.m.have_chain = true;
    s.m.chain.blocks = 0;
    zw_home_publish(&s.m, s.ui, s.m.now_s);
    CHECK("Connected genesis node with no wallet summary shows an unavailable balance",
          !strcmp(gui_ui_get(s.ui, "home.private"), "\xE2\x80\x94") &&
          !strcmp(gui_ui_get(s.ui, "home.total"), "Wallet balance unavailable") &&
          !strcmp(gui_ui_get(s.ui, "home.qualifier"), "The connected node has not reported a wallet balance."));
    scene_free(&s);
}

static void check_home_balance_repaint(struct scene *s)
{
    struct app a = { .ui = s->ui, .screen = ZW_SCREEN_HOME };
    struct gui_rect damage[8];
    (void)gui_ui_take_dirty(s->ui, damage, 8);
    update_wallet_freshness(&a, ZW_Q_BALANCES, false, true, true);
    update_wallet_freshness(&a, ZW_Q_BALANCES, true, false, true);
    update_wallet_freshness(&a, ZW_Q_BALANCES, true, true, false);
    CHECK("Discarded, failed or identical balance replies leave the table alone", gui_ui_take_dirty(s->ui, damage, 8) == 0);
    update_wallet_freshness(&a, ZW_Q_BALANCES, true, true, true);
    const struct gui_node *table = node_of(s, "h_balances");
    size_t count = gui_ui_take_dirty(s->ui, damage, 8);
    CHECK("A complete balance refresh repaints the address table", count == 1 && table &&
          damage[0].x <= table->frame.x && damage[0].y <= table->frame.y &&
          damage[0].x + damage[0].w >= table->frame.x + table->frame.w &&
          damage[0].y + damage[0].h >= table->frame.y + table->frame.h && damage[0].w < s->ui->w);
}

static void test_home_layout(void)
{
    struct scene s = {0};
    model_from(&s.m, "home_synced", "hlay", ZW_PROFILE_AUTO);
    scene_render(&s, ZW_SCREEN_HOME, 1100, 720, 1.0f);
    check_home_balance_repaint(&s);
    const struct gui_node *a = node_of(&s, "h_summary"), *b = node_of(&s, "h_addrs");
    CHECK("[17] wide: the groups sit side by side with equal widths", a && b && a->frame.y == b->frame.y &&
          abs(a->frame.w - b->frame.w) <= 1 && b->frame.x - (a->frame.x + a->frame.w) == 16);
    scene_render(&s, ZW_SCREEN_HOME, 640, 720, 1.0f);
    a = node_of(&s, "h_summary");
    b = node_of(&s, "h_addrs");
    CHECK("[17] under 820 px of content the columns stack, summary first", a && b && a->frame.x == b->frame.x &&
          b->frame.y > a->frame.y);
    s.m.wallet.private_reported = s.m.wallet.spendable = INT64_C(2099999999999999);
    s.m.wallet.total = s.m.wallet.spendable;
    scene_render(&s, ZW_SCREEN_HOME, 640, 720, 1.0f);
    const struct gui_node *amt = node_of(&s, "h_hero_amount");
    const char *txt = gui_ui_get(s.ui, "home.private");
    int32_t px = amt ? gui_ui_fit_px(s.ui, amt, txt, strlen(txt), amt->frame.w) : 0;
    CHECK("[9] the hero auto-fits: every digit at width 640, font at least 19 px", amt && px >= 19 &&
          gui_ui_run_width(GUI_FONT_STRONG, px, txt, strlen(txt)) <= amt->frame.w &&
          !strcmp(txt, "20999999.99999999 ZCL"));
    scene_free(&s);
}

static void test_status_refresh_menu(void)
{
    struct scene s = {0};
    zw_model_init(&s.m, ZW_PROFILE_Z23);
    scene_render(&s, ZW_SCREEN_HOME, 1100, 720, 1.0f);
    struct gui_event ev = {.type = GUI_EV_MOUSE_BUTTON, .button = {540, 705, 2, true, 1}};
    struct gui_action act;
    (void)gui_ui_event(s.ui, &ev, &act);
    CHECK("the status bar accepts a secondary press", gui_ui_context_press(s.ui, &ev, "statusbar"));
    ev.button.down = false;
    CHECK("releasing the button cannot reopen Refresh", !gui_ui_context_press(s.ui, &ev, "statusbar"));
    ev.button.down = true;
    s.m.menu = ZW_MENU_STATUS;
    scene_render(&s, ZW_SCREEN_HOME, 1100, 720, 1.0f);
    const struct gui_node *item = node_of(&s, "ms_refresh");
    CHECK("an open popup owns secondary clicks", !gui_ui_context_press(s.ui, &ev, "statusbar"));
    if (item) {
        ev.button.x = item->frame.x + 4;
        ev.button.y = item->frame.y + item->frame.h / 2;
        ev.button.button = 1;
        (void)gui_ui_event(s.ui, &ev, &act);
        ev.button.down = false;
    }
    CHECK("clicking Refresh emits the wallet refresh action",
          item && gui_ui_event(s.ui, &ev, &act) && !strcmp(act.name, "status.refresh"));
    scene_free(&s);
}

static void fixture_submission(struct app *a, const char *chain)
{
    a->model.have_chain = true;
    a->model.conn = ZW_CONN_ONLINE;
    snprintf(a->model.chain.chain, sizeof(a->model.chain.chain), "%s", chain);
    struct zw_send_out out = {.msg_set = true, .msg = "Tx submitted, txid 01234567..."};
    snprintf(out.submitted.txid, sizeof(out.submitted.txid), "%064x", 23);
    snprintf(out.submitted.chain, sizeof(out.submitted.chain), "%s", chain);
    zw_send_endpoint_identity(&a->model, out.submitted.endpoint);
    send_apply(a, &out);
    set_menu(a, ZW_MENU_STATUS);
}

static void check_stale_status(struct app *a)
{
    char clip[100];
    (void)gui_clipboard_set_text(a->win, "unchanged", 9);
    fixture_submission(a, "main");
    show_msg(a, "Another wallet message");
    status_action(a, "status.copy");
    CHECK("replacing a status closes the previous transaction popup",
          a->model.menu == ZW_MENU_NONE && !a->model.submitted.txid[0] &&
          gui_clipboard_get_text(a->win, clip, sizeof(clip)) == 9 && !strcmp(clip, "unchanged"));
    fixture_submission(a, "main");
    on_timer(a, T_MSG);
    CHECK("expiration retires the transaction actions", !a->model.submitted.txid[0] && a->model.menu == ZW_MENU_NONE);
    fixture_submission(a, "main");
    struct zw_result r = {.kind = ZW_Q_CHAIN, .profile = a->model.profile, .generation = a->model.generation,
                          .port = (uint16_t)(a->model.port + 1), .chain = {.chain = "main"}};
    zw_model_apply(&a->model, &r);
    status_action(a, "status.copy");
    CHECK("a different node on the same chain retires copy and the popup",
          !a->model.submitted.txid[0] && a->model.menu == ZW_MENU_NONE &&
          gui_clipboard_get_text(a->win, clip, sizeof(clip)) == 9 && !strcmp(clip, "unchanged"));
}

static void test_submitted_status_menu(void)
{
    struct scene s = {0};
    zw_model_init(&s.m, ZW_PROFILE_Z23);
    scene_render(&s, ZW_SCREEN_HOME, 1100, 720, 1.0f);
    struct app a = {.win = s.win, .ui = s.ui, .model = s.m};
    a.model.port = 18232;
    fixture_submission(&a, "main");
    s.m = a.model;
    scene_render(&s, ZW_SCREEN_HOME, 1100, 720, 1.0f);
    CHECK("submitted mainnet status offers copy, explorer and refresh",
          node_of(&s, "ms_copy") && node_of(&s, "ms_explorer") && node_of(&s, "ms_refresh"));
    char want[65], clip[100];
    snprintf(want, sizeof(want), "%064x", 23);
    status_action(&a, "status.copy");
    CHECK("status copies the complete submitted id", gui_clipboard_get_text(s.win, clip, sizeof(clip)) == 64 &&
          !strcmp(clip, want));
    fixture_submission(&a, "regtest");
    s.m = a.model;
    scene_render(&s, ZW_SCREEN_HOME, 1100, 720, 1.0f);
    CHECK("private transactions offer copy and refresh", node_of(&s, "ms_copy") && !node_of(&s, "ms_explorer"));
    status_action(&a, "status.explorer");
    CHECK("a private transaction rejects a synthetic explorer action",
          !strcmp(a.model.msg, "No block explorer is available for this transaction."));
    check_stale_status(&a);
    scene_free(&s);
}

static void test_home_row_menu(void)
{
    struct scene s = {0};
    model_from(&s.m, "home_synced", "hmenu", ZW_PROFILE_AUTO);
    scene_render(&s, ZW_SCREEN_HOME, 1100, 720, 1.0f);
    const struct gui_node *tbl = node_of(&s, "h_balances");
    struct gui_action act;
    struct gui_event ev = { .type = GUI_EV_MOUSE_BUTTON };
    ev.button.x = tbl ? tbl->frame.x + 40 : 0;
    ev.button.y = tbl ? tbl->frame.y + 47 + 10 : 0;
    ev.button.button = 2;
    ev.button.down = true;
    ev.button.clicks = 1;
    bool fired = gui_ui_event(s.ui, &ev, &act);
    CHECK("[18] right-click on a row asks for its menu", fired && !strcmp(act.name, "home.balances.menu") && act.row == 0);
    s.m.menu = ZW_MENU_ROW;
    s.m.menu_row = 0;
    scene_render(&s, ZW_SCREEN_HOME, 1100, 720, 1.0f);
    const struct gui_node *copy = node_of(&s, "mr_copy"), *send = node_of(&s, "mr_send");
    char want[80];
    snprintf(want, sizeof(want), "Send from %.40s...", ZA);
    CHECK("[18] the menu offers Copy address and Send from <40>...", copy && send &&
          !strcmp(gui_tree_text(s.t, copy), "Copy address") && !strcmp(gui_tree_text(s.t, send), want));
    ev.button.button = 1;
    ev.button.clicks = 2;
    ev.button.x = 3;
    ev.button.y = 300;
    bool closed = gui_ui_event(s.ui, &ev, &act);
    CHECK("[18] a click outside closes the menu", closed && !strcmp(act.name, "menu.close"));
    s.m.menu = ZW_MENU_NONE;
    scene_render(&s, ZW_SCREEN_HOME, 1100, 720, 1.0f);
    ev.button.x = tbl ? tbl->frame.x + 40 : 0;
    ev.button.y = tbl ? tbl->frame.y + 47 + 10 : 0;
    fired = gui_ui_event(s.ui, &ev, &act);
    CHECK("[19] double-click on a row opens it", fired && !strcmp(act.name, "home.balances.open") && act.row == 0);
    scene_free(&s);
}

/* ---- goldens ---- */

static bool golden_ok(const char *name, const struct gui_cpu_frame *f)
{
    uint8_t h[32];
    gui_frame_sha3(f, h);
    char hex[65];
    for (int i = 0; i < 32; i++) snprintf(hex + 2 * i, 3, "%02x", h[i]);
    char png[256];
    snprintf(png, sizeof(png), "build/test-artifacts/z23wallet/%s.png", name);
    if (!golden_write_png(f, "build/test-artifacts/z23wallet", png)) return false;
    FILE *g = fopen("tests/fixtures/z23wallet/golden.tsv", "r");
    char line[256], want[65] = "";
    while (g && fgets(line, sizeof(line), g)) {
        char nm[64], hx[80];
        int w, hh;
        if (sscanf(line, "%63[^\t]\t%d\t%d\t%79s", nm, &w, &hh, hx) == 4 && !strcmp(nm, name) &&
            w == f->width && hh == f->height) snprintf(want, sizeof(want), "%.64s", hx);
    }
    if (g) fclose(g);
    if (strcmp(want, hex)) printf("    golden %s: got %s want %s\n", name, hex, want[0] ? want : "(none)");
    return !strcmp(want, hex);
}

struct shot_case { const char *name, *scenario; size_t screen; float scale; enum zw_profile profile; };

static void run_golden(const struct shot_case *c)
{
    struct scene s = {0};
    hermetic_env();
    model_from(&s.m, c->scenario, c->name, c->profile);
    scene_render(&s, c->screen, 1100, 720, c->scale);
    struct gui_cpu_frame f;
    gui_cpu_acquire(s.win, &f);
    char label[96];
    snprintf(label, sizeof(label), "%s golden", c->name);
#if defined(_WIN32)
    /* Searched paths differ on Windows, so the not-found frame is Linux-only. */
    CHECK(label, s.built && (!c->scenario || golden_ok(c->name, &f)));
#else
    CHECK(label, s.built && golden_ok(c->name, &f));
#endif
    scene_free(&s);
}

#if defined(_WIN32)
#define LOCAL_LEGACY_DIR TMP "/profile/roaming/ZClassic"
#elif defined(__APPLE__)
#define LOCAL_LEGACY_DIR TMP "/profile/Library/Application Support/ZClassic"
#else
#define LOCAL_LEGACY_DIR TMP "/profile/.zclassic"
#endif

static void test_local_switch(void)
{
    struct scene s = {0};
    struct zw_result warm;
    struct zw_model promoted;
    const struct gui_node *b;
    uint64_t hidden, shown;
    hermetic_env();
    CHECK("a hermetic profile has no local zclassicd", !zw_zclassicd_local_present());
    mkdirs(LOCAL_LEGACY_DIR);
    write_file(LOCAL_LEGACY_DIR, ".cookie", "user:pass");
    CHECK("a zclassicd cookie counts as a local node", zw_zclassicd_local_present());
    model_from(&s.m, "connect_warming", "ux7local", ZW_PROFILE_AUTO);
    CHECK("connect remembers the local node once", s.m.local_zclassicd);
    scene_render(&s, ZW_SCREEN_HOME, 1100, 720, 1.0f);
    CHECK("warming without live progress hides Use local zclassicd",
          !node_of(&s, "c_local") && zw_display_progress(&s.m) < 0);
    s.m.sse_fields = ZW_SSE_STATUS;
    s.m.sse_serving = false;
    s.m.sse_percent = 40;
    zw_copy(s.m.sse_phase, sizeof(s.m.sse_phase), "Loading block index");
    s.m.profile = ZW_PROFILE_Z23;
    s.m.local_zclassicd = false;
    hidden = zw_structure_key(&s.m, ZW_SCREEN_HOME);
    s.m.local_zclassicd = true;
    shown = zw_structure_key(&s.m, ZW_SCREEN_HOME);
    CHECK("the local switch is its own structure bit", shown == (hidden | ((uint64_t)1 << 46)) && shown != hidden);
    scene_render(&s, ZW_SCREEN_HOME, 1100, 720, 1.0f);
    b = node_of(&s, "c_local");
    CHECK("warming Z23 offers Use local zclassicd",
          b && !strcmp(gui_tree_text(s.t, b), "Use local zclassicd") &&
          !strcmp(b->action, "connection.local") && node_of(&s, "c_copy"));
    s.m.local_zclassicd = false;
    scene_render(&s, ZW_SCREEN_HOME, 1100, 720, 1.0f);
    CHECK("no cookie flag hides the local switch", !node_of(&s, "c_local"));
    s.m.local_zclassicd = true;
    s.m.sse_fields = 0;
    scene_render(&s, ZW_SCREEN_HOME, 1100, 720, 1.0f);
    CHECK("dropping live progress hides the local switch again", !node_of(&s, "c_local"));
    s.m.sse_fields = ZW_SSE_STATUS;
    s.m.sse_serving = false;
    s.m.sse_percent = 40;
    s.m.have_wallet = true;
    s.m.wallet_cached = true;
    s.m.wallet.known = true;
    s.m.wallet.private_reported = 750000000;
    s.m.wallet.publicf = 0;
    s.m.wallet.total = 750000000;
    scene_render(&s, ZW_SCREEN_HOME, 1100, 720, 1.0f);
    CHECK("a cached balance stays visible while Z23 warms",
          !strcmp(gui_ui_get(s.ui, "home.private"), "7.5 ZCL") &&
          !strcmp(gui_ui_get(s.ui, "home.qualifier"), "Showing the last balance reported by this node."));
    memset(&warm, 0, sizeof(warm));
    warm.kind = ZW_Q_CHAIN;
    warm.err = ZW_ERR_RPC;
    warm.rpc.code = RPC_WARMING;
    warm.profile = ZW_PROFILE_Z23;
    zw_copy(warm.rpc.message, sizeof(warm.rpc.message), "Loading block index... 12%");
    zw_model_init(&promoted, ZW_PROFILE_AUTO);
    zw_model_apply(&promoted, &warm);
    CHECK("a warming Z23 result records the profile", promoted.profile == ZW_PROFILE_Z23);
    zw_model_free(&promoted);
    remove_file(LOCAL_LEGACY_DIR, ".cookie");
#if defined(_WIN32)
    RemoveDirectoryA(LOCAL_LEGACY_DIR);
#else
    rmdir(LOCAL_LEGACY_DIR);
#endif
    CHECK("removing the cookie hides the local node", !zw_zclassicd_local_present());
    scene_free(&s);
}

static void test_goldens(void)
{
    static const struct shot_case cases[] = {
        { "home_synced", "home_synced", ZW_SCREEN_HOME, 1.0f, ZW_PROFILE_AUTO },
        { "home_synced_175", "home_synced", ZW_SCREEN_HOME, 1.75f, ZW_PROFILE_AUTO },
        { "home_public_funds", "home_public_funds", ZW_SCREEN_HOME, 1.0f, ZW_PROFILE_AUTO },
        { "home_public_funds_175", "home_public_funds", ZW_SCREEN_HOME, 1.75f, ZW_PROFILE_AUTO },
        { "home_empty", "home_empty", ZW_SCREEN_HOME, 1.0f, ZW_PROFILE_AUTO },
        { "home_empty_175", "home_empty", ZW_SCREEN_HOME, 1.75f, ZW_PROFILE_AUTO },
        { "home_warming", "home_warming", ZW_SCREEN_HOME, 1.0f, ZW_PROFILE_AUTO },
        { "home_warming_175", "home_warming", ZW_SCREEN_HOME, 1.75f, ZW_PROFILE_AUTO },
        { "home_legacy", "home_legacy", ZW_SCREEN_HOME, 1.0f, ZW_PROFILE_AUTO },
        { "advanced_synced", "home_synced", ZW_SCREEN_ADVANCED, 1.0f, ZW_PROFILE_AUTO },
        { "advanced_syncing", "node_syncing", ZW_SCREEN_ADVANCED, 1.0f, ZW_PROFILE_AUTO },
        { "advanced_no_peers", "node_no_peers", ZW_SCREEN_ADVANCED, 1.0f, ZW_PROFILE_AUTO },
        { "home_catching_up", "home_catching_up", ZW_SCREEN_HOME, 1.0f, ZW_PROFILE_AUTO },
        { "connect_not_found", NULL, ZW_SCREEN_HOME, 1.0f, ZW_PROFILE_ZCLASSICD },
        { "connect_not_found_175", NULL, ZW_SCREEN_HOME, 1.75f, ZW_PROFILE_ZCLASSICD },
        { "connect_warming", "connect_warming", ZW_SCREEN_HOME, 1.0f, ZW_PROFILE_AUTO },
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) run_golden(&cases[i]);
}

static bool app_case_connect(struct app *a, struct node *n)
{
    a->o = &n->opt;
    zw_model_init(&a->model, n->opt.profile);
    for (enum zw_query q = 0; q < ZW_Q_COUNT; q++) {
        struct zw_result r;
        memset(&r, 0, sizeof(r));
        zw_query_run(n->rpc, q, &r);
        zw_model_apply(&a->model, &r);
    }
    a->model.last_update_s = a->model.now_s = wall_s();
    struct gui_window_desc d = { .title_utf8 = "app test", .width = 1100, .height = 720,
        .surface = GUI_SURFACE_CPU, .backend = GUI_BACKEND_HEADLESS };
    char err[64];
    gui_window_open(&d, &a->win, err, sizeof(err));
    a->tree = gui_tree_new();
    a->ui = a->tree ? gui_ui_new(a->tree) : NULL;
    if (a->ui) gui_ui_set_window(a->ui, a->win);
    a->model.send = zw_send_new();
    a->worker = zw_worker_start(a->win, &n->opt);
    a->screen = ZW_SCREEN_HOME;
    a->model_dirty = true;
    return a->win && a->tree && a->ui && a->model.send && a->worker && a->model.bal;
}

static bool app_case_up(struct app *a, struct node *n, const char *tag)
{
    memset(a, 0, sizeof(*a));
    return legacy_start(n, "send_success", tag, "rpcuser=u\nrpcpassword=p\n", "u:p") && app_case_connect(a, n);
}

static void app_case_down(struct app *a, struct node *n)
{
    zw_backup_reset(a);
    if (a->worker) zw_worker_stop(a->worker);
    zw_send_free(a->model.send);
    free(a->model.rcv.list);
    a->model.rcv.list = NULL;
    gui_ui_free(a->ui);
    gui_tree_free(a->tree);
    gui_window_close(a->win);
    zw_model_free(&a->model);
    node_stop(n);
}

static bool view_cache_session(struct app *a, const struct connection_options *connections,
                               const char *store_dir)
{
    *a = (struct app){.o = connections->launch, .connections = connections, .running = true};
    char err[64];
    if (!open_window(a, err, sizeof(err)) || !prepare_session(a)) return false;
    start_session(a, store_dir);
    return true;
}

static void view_cache_close(struct app *a)
{
    release_session(a);
    if (a->win) gui_window_close(a->win);
}

static void check_http_warmup_view(const struct app *a)
{
    int icon = gui_tree_find(a->tree, "status_icon");
    int bar = gui_tree_find(a->tree, "c_progress");
    CHECK("HTTP warmup is amber and shows the current percentage",
          icon >= 0 && a->tree->nodes[icon].style == GS_ICON_WARN &&
          !strcmp(gui_ui_get(a->ui, "status.label"), "Starting node \xC2\xB7 65%"));
    CHECK("Connect shows the live phase and progress bar while automatic polling continues",
          bar >= 0 && a->tree->nodes[bar].kind == GUI_PROGRESS && gui_tree_find(a->tree, "c_retry") < 0 &&
          !strcmp(gui_ui_get(a->ui, "connect.progress"), "650") &&
          !strcmp(gui_ui_get(a->ui, "connect.text"), "Starting Z23: Restoring chain state (65%)"));
    CHECK("Home reassures the user while the balance loads",
          !strcmp(gui_ui_get(a->ui, "home.total"), "Starting node (65%)") &&
          starts(gui_ui_get(a->ui, "home.qualifier"), "Your funds are safe."));
}

static void check_http_warmup_repoll(struct app *a, const struct node *n)
{
    write_file(n->dir, "_api_status.json",
               "{\"serving\":false,\"phase\":\"Loading wallet\",\"progress_pct\":85}");
    poll_tick(a);
    settle(a);
    CHECK("the next poll updates phase and percentage",
          zw_display_progress(&a->model) == 85 &&
          !strcmp(gui_ui_get(a->ui, "connect.text"), "Starting Z23: Loading wallet (85%)"));
    write_file(n->dir, "_api_status.json",
               "{\"serving\":false,\"phase\":\"Loading wallet\",\"progress_pct\":101}");
    poll_tick(a);
    settle(a);
    CHECK("out-of-range status preserves the unknown-progress card and summary",
          zw_display_progress(&a->model) < 0 && gui_tree_find(a->tree, "c_progress") < 0 &&
          gui_tree_find(a->tree, "c_retry") >= 0 &&
          !strcmp(gui_ui_get(a->ui, "home.total"), "Balance unavailable until the node is connected"));
}

static void test_http_warmup(void)
{
    struct node n;
    bool ready = node_start(&n, NULL, "http_warmup");
    CHECK("warmup mock starts", ready);
    if (!ready) { node_stop(&n); return; }
    write_file(n.dir, "_all.err", "-28\tLoading block index");
    write_file(n.dir, "_api_status.json",
               "{\"serving\":false,\"phase\":\"Restoring chain state\",\"progress_pct\":65}");
    n.opt.profile = ZW_PROFILE_Z23;
    n.opt.backend = GUI_BACKEND_HEADLESS;
    n.opt.width = 1100;
    n.opt.height = 720;
    n.opt.qa_frames = 1;
    struct connection_options connections = {.launch = &n.opt};
    struct app a;
    bool started = view_cache_session(&a, &connections, NULL);
    CHECK("wallet starts against the warming mock", started);
    if (started) {
        settle(&a);
        CHECK("RPC warming fetches live HTTP status when the owner socket is absent",
              a.model.conn == ZW_CONN_WARMING && zw_display_progress(&a.model) == 65 &&
              !a.model.sse_fields && zw_mock_calls(n.mock, "/api/v1/status") >= 1);
        check_http_warmup_view(&a);
        check_http_warmup_repoll(&a, &n);
    }
    view_cache_close(&a);
    node_stop(&n);
}

#define BOOT_FIX TMP "/auto boot"
#if defined(_WIN32)
#define BOOT_IMAGE "z23.exe"
#define BOOT_INSTALL BOOT_FIX "/Z23Node/releases/new"
#define BOOT_OLDER BOOT_FIX "/Z23Node/releases/old/" BOOT_IMAGE
#else
#define BOOT_IMAGE "z23"
#define BOOT_INSTALL BOOT_FIX "/.local/bin"
#endif
#define BOOT_EXPLICIT BOOT_FIX "/explicit " BOOT_IMAGE
#define BOOT_SIBLING BOOT_FIX "/sibling/" BOOT_IMAGE

/* Windows verifies PE images. Copy the running test executable, which
 * is only inspected. POSIX tests need a regular executable file. */
static bool autoboot_fixture_image(const char *path, unsigned age)
{
#if defined(_WIN32)
    wchar_t self[ZW_PATH], to[ZW_PATH];
    DWORD n = GetModuleFileNameW(NULL, self, ZW_PATH);
    if (!n || n >= ZW_PATH || !MultiByteToWideChar(CP_UTF8, 0, path, -1, to, ZW_PATH) ||
        !CopyFileW(self, to, FALSE)) return false;
    HANDLE file = CreateFileW(to, FILE_WRITE_ATTRIBUTES, 0, NULL, OPEN_EXISTING, 0, NULL);
    if (file == INVALID_HANDLE_VALUE) return false;
    FILETIME modified = {.dwLowDateTime = age * 100000000u, .dwHighDateTime = 31000000u};
    bool ok = SetFileTime(file, NULL, NULL, &modified);
    CloseHandle(file);
    return ok;
#else
    (void)age;
    FILE *f = fopen(path, "wb");
    return f && fclose(f) == 0 && chmod(path, 0700) == 0;
#endif
}

static void test_autoboot_find(void)
{
    struct zw_options o = {.z23 = BOOT_EXPLICIT};
    const char *wallet = BOOT_FIX "/sibling/z23-wallet";
    char found[ZW_PATH];
    bool ok = zw_autoboot_find(&o, wallet, BOOT_FIX, found);
    CHECK("auto-boot discovery prefers an explicit executable", ok && !strcmp(found, BOOT_EXPLICIT));
    zw_copy(o.z23, sizeof(o.z23), BOOT_FIX "/missing");
    ok = zw_autoboot_find(&o, wallet, BOOT_FIX, found);
    CHECK("auto-boot falls back from a missing override to the sibling", ok && !strcmp(found, BOOT_SIBLING));
    zw_copy(o.z23, sizeof(o.z23), BOOT_FIX);
    ok = zw_autoboot_find(&o, "", BOOT_FIX, found);
#if defined(_WIN32)
    CHECK("auto-boot chooses the newest release executable by modification time",
          ok && strstr(found, "\\new\\z23.exe"));
    CHECK("touching the older executable changes which release is selected",
          autoboot_fixture_image(BOOT_OLDER, 3) && zw_autoboot_find(&o, "", BOOT_FIX, found) &&
          strstr(found, "\\old\\z23.exe"));
#else
    CHECK("auto-boot finds the executable in the user's local bin",
          ok && !strcmp(found, BOOT_INSTALL "/" BOOT_IMAGE));
#endif
    CHECK("auto-boot rejects directories and missing candidates",
          !zw_autoboot_find(&o, "", BOOT_FIX "/missing", found) && !found[0]);
}

static unsigned autoboot_spawns;
static char autoboot_argv[5][ZW_PATH + 9];
static unsigned autoboot_stops;
static enum zw_profile autoboot_stopped_profiles[4];

static bool record_autoboot(char *const argv[])
{
    autoboot_spawns++;
    memset(autoboot_argv, 0, sizeof(autoboot_argv));
    for (size_t i = 0; argv[i] && i < sizeof(autoboot_argv) / sizeof(*autoboot_argv); i++)
        zw_copy(autoboot_argv[i], sizeof(autoboot_argv[i]), argv[i]);
    return true;
}

static bool record_autoboot_stop(const struct zw_options *o)
{
    if (autoboot_stops < sizeof(autoboot_stopped_profiles) / sizeof(*autoboot_stopped_profiles))
        autoboot_stopped_profiles[autoboot_stops] = o->profile;
    autoboot_stops++;
    return true;
}

static bool autoboot_case(enum zw_profile profile, enum zw_conn first, bool seam, bool launch)
{
    struct zw_options o = {.profile = profile, .backend = GUI_BACKEND_HEADLESS, .z23 = BOOT_EXPLICIT};
    struct app a = {.o = &o, .auto_boot_spawn = seam ? record_autoboot : NULL};
    a.model.requested = profile;
    a.model.conn = first;
    autoboot_spawns = 0;
    autoboot_probe(&a);
    bool first_ok = a.model.auto_boot_warming == launch && (a.auto_booted != 0) == launch &&
                    autoboot_spawns == (unsigned)launch;
    a.model.conn = ZW_CONN_REFUSED;
    autoboot_probe(&a);
    a.auto_boot_until = gui_now_ns();
    autoboot_warm(&a);
    return first_ok && !a.model.auto_boot_warming && poll_delay_ms(&a) >= 1000 &&
           autoboot_spawns == (unsigned)launch;
}

static void test_autoboot_args(void)
{
    CHECK("auto launches once after NOT_FOUND", autoboot_case(ZW_PROFILE_AUTO, ZW_CONN_NOT_FOUND, true, true));
    CHECK("auto-boot mainnet argv contains only the image and Tor",
          !strcmp(autoboot_argv[0], BOOT_EXPLICIT) && !strcmp(autoboot_argv[1], "-tor") && !autoboot_argv[2][0]);
    CHECK("z23 launches once after REFUSED", autoboot_case(ZW_PROFILE_Z23, ZW_CONN_REFUSED, true, true));
    CHECK("testnet launches once after NOT_FOUND", autoboot_case(ZW_PROFILE_TESTNET, ZW_CONN_NOT_FOUND, true, true));
    CHECK("default testnet argv isolates testnet3 and uses port 18023",
          !strcmp(autoboot_argv[1], "-testnet") &&
          starts(autoboot_argv[2], "-datadir=" TMP "/profile/.zclassic-c23") &&
          strstr(autoboot_argv[2], "testnet3") &&
          !strcmp(autoboot_argv[3], "-rpcport=18023") && !strcmp(autoboot_argv[4], "-tor"));
    struct zw_options o = {.public_testnet = true, .rpcport = 19023,
                           .datadir = BOOT_FIX "/custom dir", .z23 = BOOT_EXPLICIT};
    CHECK("public testnet passes custom directory and port as separate argv entries",
          zw_autoboot_start(&o, record_autoboot) && !strcmp(autoboot_argv[1], "-testnet") &&
          !strcmp(autoboot_argv[2], "-datadir=" BOOT_FIX "/custom dir") &&
          !strcmp(autoboot_argv[3], "-rpcport=19023") && !strcmp(autoboot_argv[4], "-tor"));
}

static void test_autoboot_profiles(void)
{
    CHECK("auto also launches once after REFUSED", autoboot_case(ZW_PROFILE_AUTO, ZW_CONN_REFUSED, true, true));
    CHECK("z23 also launches once after NOT_FOUND", autoboot_case(ZW_PROFILE_Z23, ZW_CONN_NOT_FOUND, true, true));
    CHECK("testnet also launches once after REFUSED", autoboot_case(ZW_PROFILE_TESTNET, ZW_CONN_REFUSED, true, true));
    CHECK("zclassicd never launches Z23", autoboot_case(ZW_PROFILE_ZCLASSICD, ZW_CONN_REFUSED, true, false));
    CHECK("Ironwood testnet launches Z23 with pinned release2 profile and public seed peers",
          autoboot_case(ZW_PROFILE_RELEASE2, ZW_CONN_NOT_FOUND, true, true) &&
          !strcmp(autoboot_argv[1], "-testnet-profile=ironwood-release2") &&
          !strncmp(autoboot_argv[2], "-testballotcatalog=", 19) &&
          !strcmp(autoboot_argv[3], "-addnode=74.50.74.102:28133"));
    CHECK("a first AUTH result disarms launch for the session",
          autoboot_case(ZW_PROFILE_AUTO, ZW_CONN_AUTH, true, false));
    CHECK("a first ONLINE result disarms launch for the session",
          autoboot_case(ZW_PROFILE_Z23, ZW_CONN_ONLINE, true, false));
    CHECK("headless never launches without an injected callback",
          autoboot_case(ZW_PROFILE_AUTO, ZW_CONN_NOT_FOUND, false, false));
}

static void test_autoboot_stop_lifecycle(struct app *a)
{
    struct gui_action retry = {.name = "connect.retry"};
    dispatch(a, &retry);
    settle(a);
    CHECK("explicit Try again while offline re-launches the silent node once",
          autoboot_spawns == 3 && !strcmp(autoboot_argv[1], "-testnet-profile=ironwood-release2"));
    autoboot_stops = 0;
    size_t stopped = autoboot_stop_all(a);
    CHECK("closing the wallet stops every node this session auto-booted",
          stopped == 2 && autoboot_stops == 2 &&
          autoboot_stopped_profiles[0] == ZW_PROFILE_Z23 &&
          autoboot_stopped_profiles[1] == ZW_PROFILE_RELEASE2);
    CHECK("closing twice does not send duplicate stops", autoboot_stop_all(a) == 0 && autoboot_stops == 2);
    struct zw_options zcd = {.profile = ZW_PROFILE_ZCLASSICD};
    CHECK("auto-boot stop refuses zclassicd", !zw_autoboot_stop(&zcd, record_autoboot_stop) && autoboot_stops == 2);
    struct zw_options missing = {.profile = ZW_PROFILE_TESTNET, .datadir = BOOT_FIX "/no-such-node"};
    CHECK("default boot_stop skips cleanly when no local node is reachable", !zw_autoboot_stop(&missing, NULL));
    struct zw_options existing_opt = {.profile = ZW_PROFILE_Z23, .backend = GUI_BACKEND_HEADLESS, .z23 = BOOT_EXPLICIT};
    struct app existing = {.o = &existing_opt, .auto_boot_spawn = record_autoboot, .auto_boot_stop = record_autoboot_stop};
    existing.model.requested = ZW_PROFILE_Z23;
    existing.model.conn = ZW_CONN_ONLINE;
    autoboot_probe(&existing);
    CHECK("closing does not stop a pre-existing node", autoboot_stop_all(&existing) == 0 && autoboot_stops == 2);
}

static void autoboot_warmed_up(struct app *a, struct node *n)
{
    CHECK("mock cookie becomes available during the warm window", zw_mock_write_cookie(n->dir, COOKIE));
    gui_virtual_clock_advance(UINT64_C(500000000));
    settle(a);
    CHECK("fast poll connects to the mock node and clears the starting status",
          a->model.conn == ZW_CONN_ONLINE && !a->model.auto_boot_warming &&
          starts(gui_ui_get(a->ui, "status.label"), "Connected") && autoboot_spawns == 1);
    zw_mock_stop(n->mock);
    n->mock = NULL;
    poll_tick(a);
    settle(a);
    CHECK("a subsequent connection failure never re-spawns",
          a->model.conn == ZW_CONN_REFUSED && autoboot_spawns == 1 &&
          !strcmp(gui_ui_get(a->ui, "status.label"), "No Connection"));
    CHECK("switching connections preserves the session launch guard",
          switch_connection(a, ZW_CONNECTION_ALTERNATE) && switch_connection(a, ZW_CONNECTION_LAUNCH));
    settle(a);
    CHECK("returning to the launch connection never starts a second node",
          a->auto_booted && autoboot_spawns == 1);
    CHECK("switching to Ironwood Testnet auto-boots its node once",
          switch_connection(a, ZW_CONNECTION_ALTERNATE));
    settle(a);
    CHECK("Ironwood switch starts ironwood-release2 once",
          autoboot_spawns == 2 && !strcmp(autoboot_argv[1], "-testnet-profile=ironwood-release2"));
    CHECK("re-entering Ironwood Testnet never starts a second Ironwood node",
          switch_connection(a, ZW_CONNECTION_LAUNCH) && switch_connection(a, ZW_CONNECTION_ALTERNATE));
    settle(a);
    CHECK("Ironwood launch guard persists across switches", autoboot_spawns == 2);
    test_autoboot_stop_lifecycle(a);
}

static void test_autoboot_headless(void)
{
    struct node n;
    if (!node_start(&n, "home_synced", "autoboot-worker")) {
        CHECK("auto-boot mock node starts", false);
        node_stop(&n);
        return;
    }
    remove_file(n.dir, ".cookie");
    zw_mock_set_clock_shift(n.mock, wall_s() - NOW_S);
    n.opt.backend = GUI_BACKEND_HEADLESS;
    n.opt.profile = ZW_PROFILE_Z23;
    n.opt.width = 1100;
    n.opt.height = 720;
    n.opt.qa_frames = 1;
    zw_copy(n.opt.z23, sizeof(n.opt.z23), BOOT_EXPLICIT);
    struct connection_options connections;
    connection_options_init(&connections, &n.opt);
    struct app a = {.o = &n.opt, .connections = &connections, .running = true,
                    .auto_boot_spawn = record_autoboot, .auto_boot_stop = record_autoboot_stop};
    char err[64];
    autoboot_spawns = 0;
    bool ready = open_window(&a, err, sizeof(err)) && prepare_session(&a);
    CHECK("auto-boot headless wallet opens", ready);
    if (ready) {
        start_session(&a, NULL);
        settle(&a);
        CHECK("first offline result starts the node and shows the 500 ms warm state",
              autoboot_spawns == 1 && a.model.conn == ZW_CONN_NOT_FOUND && poll_delay_ms(&a) == 500 &&
              !strcmp(gui_ui_get(a.ui, "status.label"), "Starting Z23 node..."));
        autoboot_warmed_up(&a, &n);
    }
    view_cache_close(&a);
    node_stop(&n);
}

static void test_autoboot(void)
{
    hermetic_env();
    mkdirs(BOOT_FIX "/sibling");
    mkdirs(BOOT_INSTALL);
#if defined(_WIN32)
    mkdirs(BOOT_FIX "/Z23Node/releases/old");
    CHECK("auto-boot older release fixture", autoboot_fixture_image(BOOT_OLDER, 1));
#endif
    CHECK("auto-boot executable fixtures",
          autoboot_fixture_image(BOOT_EXPLICIT, 1) && autoboot_fixture_image(BOOT_SIBLING, 1) &&
          autoboot_fixture_image(BOOT_INSTALL "/" BOOT_IMAGE, 2));
    test_autoboot_find();
    test_autoboot_args();
    test_autoboot_profiles();
    test_autoboot_headless();
}

static bool view_cache_file_is(const char *dir, const char *expected)
{
    char path[ZW_PATH], text[ZW_VIEW_CACHE_CAP];
    snprintf(path, sizeof(path), "%s/view-cache.txt", dir);
    FILE *f = zw_fopen_read(path);
    if (!expected || !f) {
        if (f) fclose(f);
        return !f && !expected;
    }
    size_t n = fread(text, 1, sizeof(text), f);
    bool match = feof(f) && !ferror(f) && n == strlen(expected) && !memcmp(text, expected, n);
    return fclose(f) == 0 && match;
}

static bool view_cache_is_private(const char *dir)
{
    char path[ZW_PATH];
    snprintf(path, sizeof(path), "%s/view-cache.txt", dir);
    struct platform_private_file f;
    platform_private_file_init(&f);
    if (!platform_private_file_open_observation(path, &f)) return false;
    bool private = platform_private_file_validate_owner_private(&f);
    platform_private_file_close(&f);
    return private;
}

static bool view_cache_ignored(const char *dir, enum zw_profile profile)
{
    struct zw_model m;
    zw_model_init(&m, profile);
    char last[ZW_VIEW_CACHE_CAP] = "";
    zw_view_cache_load(dir, &m, last);
    return m.conn == ZW_CONN_STARTING && !m.have_chain && !m.have_wallet &&
           !m.wallet_cached && !m.chain.blocks && !*last;
}

static void test_view_cache_rejected(const char *dir)
{
    CHECK("a cache from a different requested profile is ignored", view_cache_ignored(dir, ZW_PROFILE_TESTNET));
    write_file(dir, "view-cache.txt", "v=1\nprofile=1\nblocks=12345\n");
    CHECK("a truncated view cache is ignored", view_cache_ignored(dir, ZW_PROFILE_Z23));
    write_file(dir, "view-cache.txt", "v=1\nprofile=1\nblocks=9223372036854775808\nbest_time=1700000000\n"
               "private_zat=750000000\ntransparent_zat=200000000\npending_zat=50000000\ntestnet=0\n");
    CHECK("an overflowing cache integer is ignored", view_cache_ignored(dir, ZW_PROFILE_Z23));
    write_file(dir, "view-cache.txt", "v=1\nprofile=1\nblocks=12345\nbest_time=1700000000\n"
               "private_zat=750000000\ntransparent_zat=200000000\npending_zat=50000000\ntestnet=1\n");
    CHECK("a testnet cache is ignored even with the same mainnet profile", view_cache_ignored(dir, ZW_PROFILE_Z23));
}

static void view_cache_check_first_frame(const struct app *a)
{
    CHECK("Frame 1 shows the cached private balance and height while connecting",
          a->frames == 1 && a->model.conn == ZW_CONN_STARTING && a->model.wallet_cached &&
          a->model.have_wallet && !a->model.have_chain &&
          gui_tree_find(a->tree, "h_banner_text") >= 0 && gui_tree_find(a->tree, "h_hero_amount") >= 0 &&
          !strcmp(gui_ui_get(a->ui, "home.banner"), "Last known block 12,345") &&
          !strcmp(gui_ui_get(a->ui, "home.private"), "7.5 ZCL") &&
          starts(gui_ui_get(a->ui, "status.label"), "Connecting"));
    CHECK("cached state supplies no spend or address snapshot",
          !a->model.wallet.send_allowed && !a->model.wallet.spendable && !a->model.bal);
}

static void view_cache_check_restart(struct app *a, struct node *n, const struct connection_options *connections)
{
    write_file(n->dir, "getblockchaininfo.json", "{\"blocks\":12346,\"tiptime\":1700000075,\"chain\":\"main\"}");
    write_file(n->dir, "walletsummary.json", "{\"schema\":\"fixture\",\"spendable_zat\":800000000,"
               "\"spendable_total_zat\":800000000,\"pending_zat\":0,\"unready_zat\":0,\"public_zat\":0}");
    bool started = view_cache_session(a, connections, n->dir);
    CHECK("the cold view cache session starts", started);
    if (!started) return;
    view_cache_check_first_frame(a);
    settle(a);
    CHECK("live chain and wallet replace the startup view",
          a->model.conn == ZW_CONN_ONLINE && a->model.have_chain && !a->model.wallet_cached &&
          a->model.chain.blocks == 12346 && !strcmp(gui_ui_get(a->ui, "home.private"), "8 ZCL"));
    zw_mock_set_auth(n->mock, "offline:fixture");
    enqueue(a, ZW_Q_CHAIN);
    settle(a);
    CHECK("an auth error still shows the connection card and error status",
          a->model.conn == ZW_CONN_AUTH && gui_tree_find(a->tree, "c_card") >= 0 &&
          !strcmp(gui_ui_get(a->ui, "status.label"), "Connection needs attention"));
}

static void test_view_cache(void)
{
    struct node n;
    bool ready = node_start(&n, NULL, "view_cache");
    CHECK("the view cache fixture node starts", ready);
    if (!ready) { node_stop(&n); return; }
    n.opt.profile = ZW_PROFILE_Z23;
    n.opt.backend = GUI_BACKEND_HEADLESS;
    n.opt.width = 1100;
    n.opt.height = 720;
    remove_file(n.dir, "view-cache.txt");
    write_file(n.dir, "getblockchaininfo.json", "{\"blocks\":12345,\"tiptime\":1700000000,\"chain\":\"main\"}");
    write_file(n.dir, "getnetworkinfo.json", "{\"connections\":1}");
    write_file(n.dir, "getinfo.json", "{}");
    write_file(n.dir, "listunspent.json", "[]");
    write_file(n.dir, "z_listunspent.json", "[]");
    write_file(n.dir, "walletsummary.json", "{\"schema\":\"fixture\",\"spendable_zat\":700000000,"
               "\"spendable_total_zat\":700000000,\"pending_zat\":50000000,\"unready_zat\":0,"
               "\"public_zat\":200000000,\"address\":\"" ZA "\",\"password\":\"" COOKIE "\"}");
    const struct connection_options connections = {.launch = &n.opt};
    struct app a;
    ready = view_cache_session(&a, &connections, n.dir);
    CHECK("a fresh view cache session starts", ready);
    if (ready) {
        CHECK("a fresh Frame 1 shows the existing Connect card",
              !a.model.wallet_cached && gui_tree_find(a.tree, "c_card") >= 0);
        settle(&a);
        const char *expected = "v=1\nprofile=1\nblocks=12345\nbest_time=1700000000\n"
                               "private_zat=750000000\ntransparent_zat=200000000\npending_zat=50000000\ntestnet=0\n";
        CHECK("online cache contains exactly the numeric summary, with no credentials or addresses",
              view_cache_file_is(n.dir, expected));
        CHECK("the view cache grants private file access", view_cache_is_private(n.dir));
        remove_file(n.dir, "view-cache.txt");
        enqueue(&a, ZW_Q_CHAIN);
        enqueue(&a, ZW_Q_WALLET);
        settle(&a);
        CHECK("unchanged polls perform no cache write", view_cache_file_is(n.dir, NULL));
        write_file(n.dir, "view-cache.txt", expected);
    }
    view_cache_close(&a);
    if (ready) {
        view_cache_check_restart(&a, &n, &connections);
        view_cache_close(&a);
        test_view_cache_rejected(n.dir);
    }
    remove_file(n.dir, "view-cache.txt");
    node_stop(&n);
}

static bool app_balance_reply(struct app *a)
{
    if (!a->model.bal) return false;
    struct zw_result r = { .kind = ZW_Q_BALANCES, .generation = a->model.generation, .err = ZW_OK,
                           .profile = a->model.profile, .port = a->model.port };
    snprintf(r.datadir, sizeof(r.datadir), "%s", a->model.datadir);
    r.bal = calloc(1, sizeof(*r.bal));
    if (!r.bal) return false;
    *r.bal = *a->model.bal;
    drain_result(a, &r);
    return true;
}

static bool chooser_click(struct app *a, const char *id)
{
    int at = gui_tree_find(a->tree, id);
    if (at < 0) return false;
    struct gui_rect r = a->tree->nodes[at].frame;
    struct gui_event ev = { .type = GUI_EV_MOUSE_BUTTON };
    ev.button.x = r.x + r.w / 2;
    ev.button.y = r.y + r.h / 2;
    ev.button.button = ev.button.clicks = 1;
    ev.button.down = true;
    struct gui_action act;
    (void)gui_ui_event(a->ui, &ev, &act);
    ev.button.down = false;
    if (!gui_ui_event(a->ui, &ev, &act)) return false;
    dispatch(a, &act);
    render(a);
    return true;
}

static void press_shortcut(struct app *a, enum gui_key key, uint32_t mods)
{
    struct gui_event ev = {.type = GUI_EV_KEY, .mods = mods, .key = {key, 0, true, false}};
    handle_event(a, &ev);
    render(a);
}

static bool clipboard_is(struct app *a, const char *want)
{
    char clip[128];
    return gui_clipboard_get_text(a->win, clip, sizeof(clip)) == strlen(want) && !strcmp(clip, want);
}

static bool double_click_first_row(struct app *a, const char *id)
{
    int at = gui_tree_find(a->tree, id);
    struct gui_rect row;
    if (at < 0 || !gui_ui_table_row_rect(a->ui, &a->tree->nodes[at], 0, &row)) return false;
    struct gui_event ev = {.type = GUI_EV_MOUSE_BUTTON};
    ev.button.x = row.x + row.w / 2;
    ev.button.y = row.y + row.h / 2;
    ev.button.button = 1;
    ev.button.down = true;
    ev.button.clicks = 2;
    handle_event(a, &ev);
    render(a);
    return true;
}

static void check_shortcuts_dialog(struct app *a)
{
    press_shortcut(a, GUI_KEY_F1, 0);
    CHECK("F1 opens the keyboard shortcuts modal",
          modal_open(a) && gui_tree_find(a->tree, "shortcuts") >= 0);
    press_shortcut(a, GUI_KEY_L, GUI_MOD_CTRL);
    CHECK("the shortcuts modal blocks Ctrl+L", a->screen == ZW_SCREEN_HOME);
    press_shortcut(a, GUI_KEY_ESCAPE, 0);
    CHECK("Escape closes keyboard shortcuts", !modal_open(a) && gui_tree_find(a->tree, "shortcuts") < 0);
    press_shortcut(a, GUI_KEY_F, GUI_MOD_ALT);
    CHECK("Alt+F opens File", gui_tree_find(a->tree, "menu_file_pop") >= 0 &&
          gui_tree_find(a->tree, "mf_uri") >= 0 && gui_tree_find(a->tree, "mf_exit") >= 0);
    press_shortcut(a, GUI_KEY_ESCAPE, 0);
    press_shortcut(a, GUI_KEY_E, GUI_MOD_ALT);
    CHECK("Alt+E opens Edit", gui_tree_find(a->tree, "menu_edit_pop") >= 0 &&
          gui_tree_find(a->tree, "me_book") >= 0 && gui_tree_find(a->tree, "me_settings") >= 0);
    press_shortcut(a, GUI_KEY_ESCAPE, 0);
    press_shortcut(a, GUI_KEY_H, GUI_MOD_ALT);
    CHECK("Alt+H opens Help", gui_tree_find(a->tree, "menu_help_pop") >= 0 &&
          gui_tree_find(a->tree, "mh_about") >= 0 && gui_tree_find(a->tree, "mh_shortcuts") >= 0);
    press_shortcut(a, GUI_KEY_ESCAPE, 0);
    press_shortcut(a, GUI_KEY_H, GUI_MOD_ALT);
    CHECK("Help opens keyboard shortcuts", chooser_click(a, "mh_shortcuts") && modal_open(a));
    CHECK("OK closes keyboard shortcuts", chooser_click(a, "shortcuts_ok") && !modal_open(a));
}

static void check_hero_balance_copy(struct app *a)
{
    gui_ui_focus(a->ui, "h_hero_amount");
    const char *amount = gui_ui_get(a->ui, "home.private");
    press_shortcut(a, GUI_KEY_C, GUI_MOD_CTRL);
    CHECK("the private balance is present to copy", amount[0] != 0);
    CHECK("Ctrl+C on the private balance copies it", clipboard_is(a, amount));
    CHECK("the status bar confirms the balance copy", !strcmp(a->model.msg, "Balance copied to clipboard"));
}

static void check_receive_text_copy(struct app *a)
{
    press_shortcut(a, GUI_KEY_3, GUI_MOD_CTRL);
    gui_ui_focus(a->ui, "r_address");
    const char *address = gui_ui_get(a->ui, "receive.address");
    press_shortcut(a, GUI_KEY_C, GUI_MOD_CTRL);
    CHECK("Receive shows an address that can be copied", address[0] != 0);
    CHECK("Ctrl+C on the receive address copies it", clipboard_is(a, address));
    CHECK("a selectable address confirms the copy", !strcmp(a->model.msg, "Copied to clipboard"));
    press_shortcut(a, GUI_KEY_1, GUI_MOD_CTRL);
}

static void check_shortcut_home_copy(struct app *a)
{
    char clip[100];
    gui_ui_focus(a->ui, "h_balances");
    press_shortcut(a, GUI_KEY_END, 0);
    press_shortcut(a, GUI_KEY_C, GUI_MOD_CTRL);
    CHECK("Ctrl+C copies the full selected Home address",
          gui_clipboard_get_text(a->win, clip, sizeof(clip)) == strlen(SEND_Z0) && !strcmp(clip, SEND_Z0));
    CHECK("Home copy confirms success in the status bar", !strcmp(a->model.msg, "Address copied to clipboard"));
    char first[100];
    CHECK("Home double-click still opens Send with the clicked address",
          zw_home_row_address(&a->model, 0, first, sizeof(first)) && double_click_first_row(a, "h_balances") &&
          a->screen == ZW_SCREEN_SEND && !strcmp(a->model.send->form.from, first));
}

static void check_shortcut_activity_copy(struct app *a)
{
    const struct zw_tx other = {.txid = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"};
    const struct zw_tx match = {.txid = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"};
    zw_activity_free(a->model.act);
    a->model.act = calloc(1, sizeof(*a->model.act));
    bool ready = a->model.act && zw_activity_push(a->model.act, &other, "") &&
                 zw_activity_push(a->model.act, &match, "");
    CHECK("Activity shortcut fixture has two distinct transactions", ready);
    if (!ready) return;
    a->model.av.loaded = true;
    press_shortcut(a, GUI_KEY_4, GUI_MOD_CTRL);
    press_shortcut(a, GUI_KEY_F, GUI_MOD_CTRL);
    gui_ui_input_set(a->ui, "a_search", "bbbb");
    press_shortcut(a, GUI_KEY_L, GUI_MOD_CTRL);
    CHECK("Ctrl+L leaves the focused search input alone", a->screen == ZW_SCREEN_ACTIVITY);
    gui_ui_focus(a->ui, "a_table");
    press_shortcut(a, GUI_KEY_HOME, 0);
    press_shortcut(a, GUI_KEY_C, GUI_MOD_CTRL);
    char clip[100];
    CHECK("Ctrl+C copies the exact txid of the selected filtered row",
          gui_clipboard_get_text(a->win, clip, sizeof(clip)) == 64 && !strcmp(clip, match.txid));
    CHECK("Activity copy confirms success in the status bar",
          !strcmp(a->model.msg, "Transaction id copied to clipboard"));
}

static void check_shortcut_block_lookup(struct app *a)
{
    press_shortcut(a, GUI_KEY_1, GUI_MOD_CTRL);
    gui_ui_focus(a->ui, "nav_home");
    press_shortcut(a, GUI_KEY_L, GUI_MOD_CTRL);
    CHECK("Ctrl+L switches to Advanced and opens Block Lookup",
          a->screen == ZW_SCREEN_ADVANCED && a->model.node_blocks_open &&
          gui_tree_find(a->tree, "node_lookup") >= 0);
    CHECK("Ctrl+L focuses the lookup field", !strcmp(a->ui->focus, "node_lookup"));
    gui_ui_focus(a->ui, "node_lookup_go");
    press_shortcut(a, GUI_KEY_L, GUI_MOD_CTRL);
    CHECK("Ctrl+L refocuses the open lookup field", !strcmp(a->ui->focus, "node_lookup"));
}

static void test_wallet_shortcuts(void)
{
    struct app a;
    struct node n = {0};
    bool ready = app_case_up(&a, &n, "shortcuts");
    CHECK("Shortcut fixture starts", ready);
    if (ready) {
        zw_home_sources(a.ui, &a.model);
        zw_activity_sources(a.ui, &a.model);
        a.model_dirty = true;
        render(&a);
        check_shortcuts_dialog(&a);
        check_hero_balance_copy(&a);
        check_receive_text_copy(&a);
        check_shortcut_home_copy(&a);
        check_shortcut_activity_copy(&a);
        check_shortcut_block_lookup(&a);
    }
    app_case_down(&a, &n);
}

static void check_payment_link_menu(struct app *a)
{
    a->model_dirty = true;
    render(a);
    CHECK("More opens the Pay zclassic URI editor by click",
          chooser_click(a, "nav_more") && chooser_click(a, "mf_uri") &&
          a->screen == ZW_SCREEN_SEND && a->model.send->dlg == ZW_DLG_URI);
    static const char uri[] = "zclassic:" SEND_Z0 "?msg=4869";
    gui_clipboard_set_text(a->win, uri, sizeof(uri) - 1);
    struct gui_event paste = { .type = GUI_EV_KEY, .mods = GUI_MOD_CTRL, .key = { GUI_KEY_V, 0, true, false } };
    struct gui_action action;
    if (gui_ui_event(a->ui, &paste, &action)) dispatch(a, &action);
    CHECK("pasted payment link fills an editable draft",
          chooser_click(a, "su_apply") && a->model.send->dlg == ZW_DLG_NONE &&
          !strcmp(a->model.send->form.to[0].addr, SEND_Z0) && !strcmp(a->model.send->form.to[0].memo, "Hi"));
}

static void check_payment_link_launch(struct app *a)
{
    char *argv[] = {"z23-wallet", "zclassic:" SEND_T1 "?amount=0.125"};
    struct zw_options options;
    char error[160];
    CHECK("positional payment link is accepted", zw_args_parse(2, argv, &options, error, sizeof(error)));
    a->launch_uri = options.payment_uri;
    a->model.wallet_cached = true;
    open_uri(a);
    CHECK("startup link waits for fresh balances", a->uri_requested && a->model.send->dlg == ZW_DLG_NONE);
    a->model.wallet_cached = false;
    CHECK("fresh balance opens draft replacement without losing the first recipient",
          app_balance_reply(a) && !a->uri_requested && a->model.send->dlg == ZW_DLG_DISCARD &&
          !strcmp(a->model.send->form.to[0].addr, SEND_Z0));
}

static void test_payment_link_actions(void)
{
    struct app a;
    struct node n;
    bool ready = app_case_up(&a, &n, "menu_uri");
    CHECK("payment link fixture starts", ready);
    if (ready) {
        check_payment_link_menu(&a);
        check_payment_link_launch(&a);
        CHECK("click and startup link leave submission to the owner",
              !zw_mock_saw(n.mock, "z_sendmany") && !zw_mock_saw(n.mock, "core.wallet.transaction.send"));
        app_case_down(&a, &n);
    }
}

static void test_fee_menu(void)
{
    struct app a;
    struct node n;
    if (!app_case_up(&a, &n, "owner_fee")) { CHECK("fee menu fixture opens", false); return; }
    const char *dir = TMP "/fee_preference";
    mkdirs(dir);
    remove_file(dir, "allow-custom-fees");
    zw_send_open_store(a.model.send, dir);
    a.model.owner_interactive = true;
    a.model_dirty = true;
    render(&a);
    CHECK("More enables the owner's custom fee", chooser_click(&a, "nav_more") && chooser_click(&a, "me_fees") &&
          a.model.send->form.explicit_fee && a.model.menu == ZW_MENU_NONE);
    dispatch(&a, &(struct gui_action){ .name = "menu.customfees" });
    CHECK("stale action outside Edit preserves the preference", a.model.send->form.explicit_fee);
    CHECK("More restores the default fee", chooser_click(&a, "nav_more") && chooser_click(&a, "me_fees") &&
          !a.model.send->form.explicit_fee && a.model.send->form.fee == ZW_DEFAULT_FEE);
    app_case_down(&a, &n);
}

static void chooser_open(struct app *a)
{
    dispatch(a, &(struct gui_action){ .name = "menu.edit" });
    render(a);
    CHECK("Edit exposes the wallet connection chooser", gui_tree_find(a->tree, "me_settings") >= 0);
    dispatch(a, &(struct gui_action){ .name = "connection.open" });
    render(a);
    CHECK("the connection chooser shows the active selection", gui_tree_find(a->tree, "connection_current") >= 0);
}

static void chooser_apply(struct app *a)
{
    chooser_open(a);
    dispatch(a, &(struct gui_action){ .name = "connection.switch" });
}

static void chooser_refuses_pending(struct app *a)
{
    a->model.send->pend.active = true;
    a->model.send->pend.finished = true;
    snprintf(a->model.send->pend.opid, sizeof(a->model.send->pend.opid), "opid-keep");
    const struct zw_options *before = a->o;
    chooser_apply(a);
    CHECK("unresolved operation stays on its sender and remains visible",
          a->o == before && a->screen == ZW_SCREEN_SEND && a->model.send->pend.active &&
          !strcmp(a->model.send->pend.opid, "opid-keep"));
    memset(&a->model.send->pend, 0, sizeof(a->model.send->pend));
}

static void chooser_research_fixture(struct node *n)
{
    const char *dir = TMP "/fbprofile/.zclassic-c23-ironwood-release2";
    char port[16];
    snprintf(port, sizeof(port), "%u", (unsigned)n->port);
    mkdirs(dir);
    set_env("HOME", TMP "/fbprofile");
    set_env("APPDATA", TMP "/fbprofile/roaming");
    zw_mock_write_cookie(dir, COOKIE);
    write_file(dir, ".rpcport", port);
    write_file(n->dir, "getblockhash.json", "\"0eadaa0b42b377b8d05d1a9b313f1795b8ac4553217a5d06b0f66cddff8c78e7\"");
    write_file(n->dir, "getblockchaininfo.json", "{\"chain\":\"ironwood-rel2\",\"blocks\":29,\"headers\":29}");
    write_file(n->dir, "walletsummary.json", "{\"schema\":\"zcl.wallet_summary.v1\",\"spendable_zat\":700000000}");
    write_file(n->dir, "getnetworkinfo.json", "{\"connections\":1}");
    write_file(n->dir, "getinfo.json", "{}");
    write_file(n->dir, "listunspent.json", "[]");
    write_file(n->dir, "z_listunspent.json", "[]");
}

static void chooser_check_title(const char *expected)
{
    CHECK("window title matches the selected network before polling",
          !strcmp(observed_title, expected));
}

static bool ironwood_banner_visible(const struct gui_tree *tree)
{
    int i = gui_tree_find(tree, "testnet_banner_text");
    if (i < 0) return false;
    const struct gui_node *n = &tree->nodes[i];
    return n->style == GS_BANNER_SYNCING && n->frame.w > 0 && n->frame.h > 0 &&
           strstr(gui_tree_text(tree, n), "IRONWOOD TESTNET");
}

static void test_ironwood_connection_banners(void)
{
    struct scene s = {0};
    zw_model_init(&s.m, ZW_PROFILE_RELEASE2);
    s.m.conn = ZW_CONN_REFUSED;
    s.m.port = 28123;
    scene_render(&s, ZW_SCREEN_HOME, 640, 420, 1.0f);
    CHECK("offline Ironwood Home shows the banner, connection error and retry at minimum width",
          ironwood_banner_visible(s.t) && node_of(&s, "c_retry") &&
          strstr(gui_ui_get(s.ui, "connect.text"), "28123"));
    s.m.conn = ZW_CONN_ONLINE;
    s.m.have_chain = true;
    snprintf(s.m.chain.chain, sizeof(s.m.chain.chain), "ironwood-rel2");
    scene_render(&s, ZW_SCREEN_HOME, 640, 420, 1.0f);
    CHECK("Ironwood at genesis shows the selection above the sync banner",
          ironwood_banner_visible(s.t) && node_of(&s, "h_banner") &&
          node_of(&s, "testnet_banner")->frame.y < node_of(&s, "h_banner")->frame.y &&
          strstr(gui_ui_get(s.ui, "home.banner"), "finding the latest blocks"));
    scene_free(&s);
}

static void test_reported_network_banner(void)
{
    struct scene s = {0};
    zw_model_init(&s.m, ZW_PROFILE_AUTO);
    s.m.conn = ZW_CONN_ONLINE;
    s.m.have_chain = true;
    for (size_t page = 0; page < ZW_SCREEN_COUNT; page++) {
        snprintf(s.m.chain.chain, sizeof(s.m.chain.chain), "test");
        scene_render(&s, page, 900, 600, 1.0f);
        uint64_t ordinary_key = zw_structure_key(&s.m, page);
        snprintf(s.m.chain.chain, sizeof(s.m.chain.chain), "ironwood-rel2");
        scene_render(&s, page, 900, 600, 1.0f);
        const struct gui_node *n = node_of(&s, "testnet_banner_text");
        CHECK("node-reported Ironwood rebuilds each page and describes the connected network",
              ordinary_key != zw_structure_key(&s.m, page) && n &&
              strstr(gui_tree_text(s.t, n), "IRONWOOD TESTNET"));
        if (page == ZW_SCREEN_HOME)
            CHECK("a node report preserves the ordinary Home controls", node_of(&s, "h_send"));
        snprintf(s.m.chain.chain, sizeof(s.m.chain.chain), "test");
        scene_render(&s, page, 900, 600, 1.0f);
        CHECK("a different node report restores the public testnet banner on each page",
              ordinary_key == zw_structure_key(&s.m, page) &&
              strstr(gui_tree_text(s.t, node_of(&s, "testnet_banner_text")), "TESTNET WARNING"));
    }
    snprintf(s.m.chain.chain, sizeof(s.m.chain.chain), "ironwood");
    scene_render(&s, ZW_SCREEN_HOME, 900, 600, 1.0f);
    CHECK("original Ironwood also identifies itself by its reported network", ironwood_banner_visible(s.t));
    s.m.conn = ZW_CONN_REFUSED;
    scene_render(&s, ZW_SCREEN_HOME, 900, 600, 1.0f);
    CHECK("ordinary offline connection shows its error without a cached network claim",
          node_of(&s, "c_retry") && !node_of(&s, "testnet_banner"));
    scene_free(&s);
}

static void check_ironwood_pages(struct app *a)
{
    CHECK("synced Ironwood Home retains both its testnet banner and verified tip",
          ironwood_banner_visible(a->tree) && gui_tree_find(a->tree, "h_pill") >= 0);
    CHECK("Ironwood Home enables Send and Receive actions",
          gui_tree_find(a->tree, "h_send") >= 0 && gui_tree_find(a->tree, "h_receive") >= 0);
    set_menu(a, ZW_MENU_ROW);
    render(a);
    int row_send = gui_tree_find(a->tree, "mr_send");
    CHECK("the balance row menu enables Send from on Ironwood testnet", row_send >= 0 &&
          !(a->tree->nodes[row_send].flags & GUI_F_DISABLED));
    set_menu(a, ZW_MENU_NONE);
    for (size_t page = ZW_SCREEN_SEND; page <= ZW_SCREEN_ACTIVITY; page++) {
        set_screen(a, page);
        render(a);
        CHECK("network selection stays prominent on each wallet page", ironwood_banner_visible(a->tree));
    }
    set_screen(a, ZW_SCREEN_SEND);
    render(a);
    CHECK("Send controls are active on Ironwood testnet with the banner visible",
          ironwood_banner_visible(a->tree) && gui_tree_find(a->tree, "s_review") >= 0);
    set_screen(a, ZW_SCREEN_HOME);
    render(a);
}

static void chooser_check_round_trip(struct app *a, struct node *research)
{
    const struct zw_options *ordinary = a->o;
    uint32_t generation = a->model.generation;
    snprintf(a->model.rcv.fresh_z, sizeof(a->model.rcv.fresh_z), "previous-session");
    chooser_apply(a);
    CHECK("fresh Ironwood testnet session clears addresses and balances before reading",
          a->o->profile == ZW_PROFILE_RELEASE2 && a->model.generation != generation &&
          !a->model.have_wallet && !a->model.rcv.fresh_z[0] && !a->model.bal);
    struct zw_result stale = { .kind = ZW_Q_WALLET, .generation = generation, .err = ZW_OK };
    drain_result(a, &stale);
    CHECK("retired wallet result cannot restore the old balance", !a->model.have_wallet);
    CHECK("selected read-only profile is visible before the first response",
          gui_tree_find(a->tree, "status_release2") >= 0);
    CHECK("the Ironwood selection banner appears before verification", ironwood_banner_visible(a->tree));
    chooser_check_title("IRONWOOD TESTNET - Z23 Wallet v" ZW_VERSION);
    settle(a);
    CHECK("verified Ironwood testnet wallet and height come from the new loopback node",
          a->model.port == research->port && a->model.have_chain && a->model.chain.blocks == 29 &&
          !strcmp(a->model.chain.chain, "ironwood-rel2") && a->model.have_wallet &&
          a->model.wallet.spendable == 700000000);
    check_ironwood_pages(a);
    chooser_apply(a);
    CHECK("switch back clears Ironwood testnet readings and restores the exact ordinary launch options",
          a->o == ordinary && !a->model.have_wallet && !a->model.have_chain);
    CHECK("ordinary status bar returns to its original layout", gui_tree_find(a->tree, "status_release2") < 0);
    CHECK("returning to ordinary wallet removes the Ironwood banner",
          gui_tree_find(a->tree, "ironwood_banner") < 0);
    chooser_check_title("Z23 Wallet v" ZW_VERSION);
    settle(a);
    CHECK("ordinary wallet reconnects to its own authenticated endpoint",
          a->model.port == ordinary->rpcport && a->model.have_wallet &&
          a->model.profile == ZW_PROFILE_ZCLASSICD);
}

static void chooser_wrong_network(struct app *a, struct node *research)
{
    size_t calls = zw_mock_calls(research->mock, "walletsummary");
    write_file(research->dir, "getblockchaininfo.json", "{\"chain\":\"ironwood\",\"blocks\":30}");
    chooser_apply(a);
    settle(a);
    CHECK("original Ironwood cannot expose either wallet's balance through Ironwood testnet",
          !a->model.have_wallet && !a->model.have_chain &&
          zw_mock_calls(research->mock, "walletsummary") == calls);
    CHECK("wrong-network diagnostics and selection banner remain visible together",
          gui_tree_find(a->tree, "c_text") >= 0 && ironwood_banner_visible(a->tree) &&
          strstr(gui_ui_get(a->ui, "connect.text"), "Expected the Ironwood testnet chain and genesis"));
    CHECK("the Ironwood error card opens the connection chooser without switching wallets",
          chooser_click(a, "c_connection") && a->model.menu == ZW_MENU_CONNECTION &&
          a->o->profile == ZW_PROFILE_RELEASE2 && !a->model.have_wallet);
    CHECK("return from the error card restores the launch settings",
          chooser_click(a, "connection_switch"));
    settle(a);
    CHECK("an identity failure still permits returning to the original wallet",
          a->model.profile == ZW_PROFILE_ZCLASSICD && a->model.have_wallet);
}

static bool click_connection(struct app *a, const char *button)
{
    return chooser_click(a, "nav_settings") && chooser_click(a, button);
}

static void chooser_local_round_trip(struct app *a, const struct node *local)
{
    const struct zw_options *launch = a->o;
    CHECK("Settings opens the existing local zclassicd wallet by click", click_connection(a, "connection_local"));
    CHECK("the local preset clears the launch folder and port before discovery",
          a->o->profile == ZW_PROFILE_ZCLASSICD && !a->o->datadir[0] && !a->o->rpcport && !a->model.have_wallet);
    settle(a);
    CHECK("local discovery reads its own wallet through authenticated loopback RPC",
          a->model.port == local->port && !strcmp(a->model.datadir, LEGACY_HOME) && a->model.have_wallet &&
          a->model.wallet.total == INT64_C(1590000000));
    CHECK("the local wallet can switch directly to Ironwood", click_connection(a, "connection_switch"));
    chooser_check_title("IRONWOOD TESTNET - Z23 Wallet v" ZW_VERSION);
    settle(a);
    CHECK("Ironwood verifies its own chain after leaving the existing wallet",
          a->model.have_chain && !strcmp(a->model.chain.chain, "ironwood-rel2") && a->model.have_wallet);
    CHECK("Ironwood can select the local zclassicd wallet again", click_connection(a, "connection_local"));
    chooser_check_title("Z23 Wallet v" ZW_VERSION);
    CHECK("Return restores the original launch folder and port after three switches",
          click_connection(a, "connection_return") && a->o == launch);
    settle(a);
    CHECK("the original launch endpoint responds again", a->model.have_wallet && a->model.port == launch->rpcport &&
          !strcmp(a->model.datadir, launch->datadir));
}

static void chooser_existing_wallet(struct app *a)
{
    struct node local;
    if (!node_start(&local, "legacy_conf", "chooser_existing")) { CHECK("local wallet fixture starts", false); return; }
    char conf[96];
    snprintf(conf, sizeof(conf), "rpcuser=u\nrpcpassword=p\nrpcport=%u\n", (unsigned)local.port);
    mkdirs(LEGACY_HOME);
    write_file(LEGACY_HOME, "zclassic.conf", conf);
    zw_mock_set_auth(local.mock, "u:p");
    const struct zw_options *launch = a->o;
    a->model.send->pend.active = true;
    CHECK("an unresolved payment keeps the local-wallet click on its original connection",
          click_connection(a, "connection_local") && a->screen == ZW_SCREEN_SEND && a->o == launch && a->model.send->pend.active);
    a->model.send->pend.active = false;
    chooser_local_round_trip(a, &local);
    CHECK("selecting the existing wallet never sends or generates an address",
          !zw_mock_calls(local.mock, "z_sendmany") && !zw_mock_calls(local.mock, "getnewaddress"));
    node_stop(&local);
    remove_file(LEGACY_HOME, "zclassic.conf");
}

static void test_connection_chooser(void)
{
    struct app a;
    struct node ordinary, research;
    bool ready = app_case_up(&a, &ordinary, "chooser_ordinary");
    CHECK("ordinary chooser control starts", ready);
    if (!ready) { app_case_down(&a, &ordinary); return; }
    ready = node_start(&research, NULL, "chooser_research");
    CHECK("independent research node starts", ready);
    if (ready) {
        struct connection_options connections;
        ordinary.opt.qa_frames = 1; /* widget fixtures do not open an operator's payment store */
        connection_options_init(&connections, a.o);
        a.connections = &connections;
        a.model.launch_profile = a.o->profile;
        chooser_research_fixture(&research);
        chooser_refuses_pending(&a);
        chooser_check_round_trip(&a, &research);
        chooser_existing_wallet(&a);
        chooser_wrong_network(&a, &research);
        CHECK("switching sends no payment or new address request",
              !zw_mock_calls(research.mock, "z_sendmany") && !zw_mock_calls(research.mock, "getnewaddress"));
    }
    node_stop(&research);
    app_case_down(&a, &ordinary);
    hermetic_env();
}

static bool app_replacement_reply(struct app *a)
{
    struct zw_result r = { .kind = ZW_Q_BALANCES, .generation = a->model.generation, .err = ZW_OK,
                           .profile = a->model.profile, .port = a->model.port };
    snprintf(r.datadir, sizeof(r.datadir), "%s", a->model.datadir);
    r.bal = calloc(1, sizeof(*r.bal));
    if (!r.bal) return false;
    r.bal->n = 2;
    r.bal->rows[0] = (struct zw_bal_row){ .addr = SEND_T2, .kind = ZW_ADDR_PUBLIC,
                                          .zat = 900000000, .confirmed_zat = 900000000 };
    r.bal->rows[1] = (struct zw_bal_row){ .addr = SEND_Z1, .kind = ZW_ADDR_SAPLING,
                                          .zat = 1250000000, .confirmed_zat = 1250000000 };
    drain_result(a, &r);
    return true;
}

static void app_open_confirm(struct app *a)
{
    zw_send_prefill_from(a->model.send, SEND_T1);
    snprintf(a->model.send->form.to[0].addr, sizeof(a->model.send->form.to[0].addr), "%s", SEND_T1);
    snprintf(a->model.send->form.to[0].amount, sizeof(a->model.send->form.to[0].amount), "1");
    a->model.chain.tiptime = wall_s();
    a->model.last_update_s = wall_s();
    send_action(a, "send.review");
}

static void test_receive_reconnect(void)
{
    struct app a;
    struct node n;
    if (!app_case_up(&a, &n, "receive_reconnect")) {
        CHECK("Receive reconnect fixture starts", false);
        app_case_down(&a, &n);
        return;
    }
    set_screen(&a, ZW_SCREEN_RECEIVE);
    settle(&a);
    zw_mock_set_auth(n.mock, "other:fixture");
    refresh_now(&a);
    settle(&a);
    CHECK("Receive hides its address when the session loses authentication",
          a.model.conn != ZW_CONN_ONLINE && !zw_receive_address(&a.model));
    size_t reads = zw_mock_calls(n.mock, "z_listaddresses");
    zw_mock_set_auth(n.mock, "u:p");
    refresh_now(&a);
    settle(&a);
    CHECK("the first successful reconnect refreshes the open Receive roster",
          a.model.conn == ZW_CONN_ONLINE && zw_mock_calls(n.mock, "z_listaddresses") > reads &&
          zw_receive_roster_has(&a.model.rcv, SEND_Z1));
    app_case_down(&a, &n);
}

static void test_app_review_handover(void)
{
    struct app a;
    struct node n;
    if (!app_case_up(&a, &n, "app_review_handover")) { CHECK("app review fixture", false); app_case_down(&a, &n); return; }
    CHECK("app accepts its initial balance snapshot", app_balance_reply(&a));
    app_open_confirm(&a);
    CHECK("app opens a bound confirmation", a.model.send->dlg == ZW_DLG_CONFIRM && a.model.send->review_bound);
    refresh_now(&a);
    CHECK("F5 closes and invalidates the confirmation",
          a.model.send->dlg == ZW_DLG_NONE && !a.model.send->review_bound && !a.model.send->pending.n);
    send_action(&a, "send.confirm.go");
    CHECK("F5 cannot commit through the refreshed wallet",
          !a.model.send->runner && !zw_mock_saw(n.mock, "\"method\":\"z_sendmany\""));
    app_case_down(&a, &n);
}

static void test_app_activity_refresh(void)
{
    struct app a;
    struct node n;
    if (!app_case_up(&a, &n, "app_activity_refresh")) {
        CHECK("app Activity refresh fixture", false);
        app_case_down(&a, &n);
        return;
    }
    a.screen = ZW_SCREEN_ACTIVITY;
    struct zw_result history = { .kind = ZW_Q_ACTIVITY, .port = a.model.port, .profile = a.model.profile,
                                 .generation = a.model.generation, .regtest = a.model.regtest, .testnet = a.model.testnet };
    snprintf(history.datadir, sizeof(history.datadir), "%s", a.model.datadir);
    history.act = calloc(1, sizeof(*history.act));
    struct zw_tx row = { .zat = 125 };
    CHECK("Activity fixture contains a payment", history.act && zw_activity_push(history.act, &row, ""));
    drain_result(&a, &history);
    refresh_now(&a);
    CHECK("F5 keeps the accepted payment while reading history",
          a.model.av.loaded && a.model.act && a.model.act->n == 1 && a.model.act->rows[0].zat == 125);
    a.model.last_update_s = NOW_S;
    history.act = calloc(1, sizeof(*history.act));
    CHECK("late successful fixture carries an empty page", history.act != NULL);
    drain_result(&a, &history);
    CHECK("a successful reply queued before F5 cannot replace or redate the payment",
          a.model.act && a.model.act->n == 1 && a.model.last_update_s == NOW_S);
    history.err = ZW_ERR_RPC;
    drain_result(&a, &history);
    CHECK("an error queued before F5 cannot change the displayed state", !a.model.av.failed);
    history.generation = a.model.generation;
    drain_result(&a, &history);
    CHECK("a current refresh failure keeps the payment with an error",
          a.model.av.failed && a.model.act && a.model.act->n == 1);
    app_case_down(&a, &n);
}

static void test_app_home_handover(void)
{
    struct app a;
    struct node n;
    if (!app_case_up(&a, &n, "app_home_handover")) { CHECK("app Home fixture", false); app_case_down(&a, &n); return; }
    CHECK("app Home accepts its initial snapshot", app_balance_reply(&a));
    app_open_confirm(&a);
    struct zw_result change = { .kind = ZW_Q_CHAIN, .generation = a.model.generation, .err = ZW_OK,
                                .profile = ZW_PROFILE_Z23, .port = (uint16_t)(a.model.port + 1) };
    snprintf(change.datadir, sizeof(change.datadir), "%s", TMP "/replacement_wallet");
    drain_result(&a, &change);
    CHECK("automatic handover invalidates confirmation", a.model.send->dlg == ZW_DLG_NONE && !a.model.send->review_bound);
    zw_send_clear_form(a.model.send, a.ui);
    home_shield(&a, NULL);
    CHECK("stale balances cannot recreate a Home snapshot", !a.model.rcv.list && !a.model.rcv.fresh);
    CHECK("stale Home stays out of Send", a.screen == ZW_SCREEN_HOME && !a.model.send->form.to[0].addr[0]);
    CHECK("replacement balances arrive", app_replacement_reply(&a));
    home_shield(&a, NULL);
    CHECK("fresh balances restore Home shielding", a.model.rcv.list && a.screen == ZW_SCREEN_SEND);
    CHECK("replacement source and target supersede the old wallet",
          !strcmp(a.model.send->form.from, SEND_T2) && !strcmp(a.model.send->form.to[0].addr, SEND_Z1));
    CHECK("old addresses do not survive replacement", strcmp(a.model.send->form.from, SEND_T1) &&
          strcmp(a.model.send->form.to[0].addr, SEND_Z0));
    app_case_down(&a, &n);
}

#if defined(__APPLE__)
static long long bench_field(const char *line, const char *key)
{
    char pat[40];
    const char *p;
    snprintf(pat, sizeof pat, "%s=", key);
    p = strstr(line, pat);
    return p ? strtoll(p + strlen(pat), NULL, 10) : -2;
}
#endif

/* --bench must name this process's memory and its own file. Linux reads
 * /proc; macOS has no /proc, so a missing number is a failure there. */
static void test_bench_host_memory(void)
{
    struct zw_bench b = { .first_frame_ms = 1, .first_data_ms = 2 };
    const char *path = TMP "/bench-host.txt";
    mkdirs(TMP);
    CHECK("bench line is written", zw_bench_write(path, &b));
#if defined(__APPLE__)
    char line[240] = "";
    FILE *f = fopen(path, "rb");
    if (f) {
        if (!fgets(line, sizeof line, f)) line[0] = 0;
        fclose(f);
    }
    printf("  bench line: %s", line[0] ? line : "(empty)\n");
    CHECK("macOS bench reports resident memory", bench_field(line, "rss_kb") > 0);
    CHECK("macOS bench reports private memory", bench_field(line, "private_kb") > 0);
    CHECK("macOS bench reports the executable size", bench_field(line, "exe_bytes") > 0);
#else
    printf("  macOS bench reports resident memory... SKIP\n");
#endif
}

static void test_node_line_send_wording(void)
{
    struct zw_model m = { .conn = ZW_CONN_ONLINE, .profile = ZW_PROFILE_ZCLASSICD, .port = 8023,
                          .have_info = true, .info = { .version = 2010212 } };
    char line[160];
    zw_node_line(&m, line, sizeof(line));
    CHECK("zclassicd node line no longer claims read only",
          !strcmp(line, "Node: zclassicd v2.1.2-beta13 at 127.0.0.1:8023") && !strstr(line, "read only"));
    struct scene s = { .m = m };
    scene_render(&s, ZW_SCREEN_HOME, 1100, 720, 1.0f);
    const char *about = gui_ui_get(s.ui, "about.node");
    CHECK("About no longer claims zclassicd is read only",
          !strcmp(about, "Node (zclassicd): v2.1.2-beta13 at 127.0.0.1:8023") && !strstr(about, "read only"));
    scene_free(&s);
}

static struct zw_balances *receive_row(const char *addr, uint8_t kind)
{
    struct zw_balances *bal = calloc(1, sizeof(*bal));
    if (!bal) return NULL;
    bal->n = 1;
    snprintf(bal->rows[0].addr, sizeof(bal->rows[0].addr), "%s", addr);
    bal->rows[0].kind = kind;
    return bal;
}

static bool receive_qr_pixels(const struct gui_surface *s, struct gui_rect f, const struct qr_matrix *q)
{
    int width = (int)q->width, quiet = (int)ZCL_QR_QUIET_MODULES;
    int grid = width + 2 * quiet;
    int module = (f.w < f.h ? f.w : f.h) / grid, side = grid * module;
    int left = f.x + (f.w - side) / 2, top = f.y + (f.h - side) / 2;
    if (module < 2 || left < 0 || top < 0 || left + side > s->w || top + side > s->h) return false;
    for (int y = 0; y < side; ++y) {
        int row = y / module - quiet;
        for (int x = 0; x < side; ++x) {
            int col = x / module - quiet;
            bool black = row >= 0 && row < width && col >= 0 && col < width && q->modules[row * width + col];
            if ((s->px[(top + y) * s->stride + left + x] & 0xffffffu) != (black ? 0u : 0xffffffu)) return false;
        }
    }
    return true;
}

static bool receive_qr_matches(struct scene *s, const char *address)
{
    struct gui_cpu_frame frame;
    struct qr_matrix expected;
    const struct gui_node *node = node_of(s, "r_qr");
    if (!node || !gui_cpu_acquire(s->win, &frame) || !qr_matrix_encode(address, &expected, NULL, 0)) return false;
    struct gui_surface surf = gui_surface_from_frame(&frame);
    gui_ui_paint(s->ui, &surf, NULL, 0);
    bool ok = receive_qr_pixels(&surf, node->frame, &expected);
    qr_matrix_free(&expected);
    return ok;
}

static void fill_request_fields(struct app *a, const char *amount, const char *memo)
{
    (void)gui_ui_input_find(a->ui, "r_amount", true, 20);
    (void)gui_ui_input_find(a->ui, "r_memo", true, ZW_MEMO_MAX);
    gui_ui_input_set(a->ui, "r_amount", amount);
    gui_ui_input_set(a->ui, "r_memo", memo);
    render(a);
}

static void check_receive_shortcut(struct app *a)
{
    const uint32_t mods = GUI_MOD_CTRL | GUI_MOD_SHIFT;
    a->screen = ZW_SCREEN_RECEIVE;
    a->model_dirty = true;
    snprintf(a->model.rcv.fresh_z, sizeof(a->model.rcv.fresh_z), "%s", SEND_Z0);
    render(a);
    fill_request_fields(a, "0.125", "");
    gui_ui_focus(a->ui, "nav_receive");
    gui_clipboard_set_text(a->win, "prior", 5);
    press_shortcut(a, GUI_KEY_C, mods);
    CHECK("Ctrl+Shift+C copies the active Receive address even with a payment request",
          a->model.rcv.request_ready && clipboard_is(a, SEND_Z0) &&
          !strcmp(a->model.msg, "Address copied to clipboard"));

    gui_clipboard_set_text(a->win, "prior", 5);
    gui_ui_focus(a->ui, "r_memo");
    press_shortcut(a, GUI_KEY_C, mods);
    CHECK("the Receive shortcut respects a focused text field", clipboard_is(a, "prior"));

    gui_ui_focus(a->ui, "nav_receive");
    press_shortcut(a, GUI_KEY_F1, 0);
    press_shortcut(a, GUI_KEY_C, mods);
    CHECK("the Receive shortcut respects a modal dialog", modal_open(a) && clipboard_is(a, "prior"));
    press_shortcut(a, GUI_KEY_ESCAPE, 0);
}

static void check_receive_to_send(struct app *a)
{
    static const char memo[] = "Hi & = \xc3\xa9";
    static const char want[] = "zclassic:" SEND_Z0 "?amt=0.125&memo=48692026203d20c3a9";
    char clip[1200] = "";
    a->screen = ZW_SCREEN_RECEIVE;
    a->model_dirty = true;
    snprintf(a->model.rcv.fresh_z, sizeof(a->model.rcv.fresh_z), "%s", SEND_Z0);
    render(a);
    fill_request_fields(a, "0.12500000", memo);
    struct scene view = {.win = a->win, .t = a->tree, .ui = a->ui};
    CHECK("Receive paints the request URI including the hex UTF-8 memo", receive_qr_matches(&view, want));
    CHECK("Copy address keeps the plain address with a request active", chooser_click(a, "r_copy") &&
          gui_clipboard_get_text(a->win, clip, sizeof(clip)) == strlen(SEND_Z0) && !strcmp(clip, SEND_Z0));
    CHECK("Copy payment request matches the scanned payload byte for byte", chooser_click(a, "r_copyreq") &&
          gui_clipboard_get_text(a->win, clip, sizeof(clip)) == strlen(want) && !strcmp(clip, want));
    CHECK("the payment link editor opens from the Receive screen", chooser_click(a, "nav_more") &&
          chooser_click(a, "mf_uri") && a->model.send->dlg == ZW_DLG_URI);
    struct gui_event paste = {.type = GUI_EV_KEY, .mods = GUI_MOD_CTRL, .key = {GUI_KEY_V, 0, true, false}};
    struct gui_action action;
    if (gui_ui_event(a->ui, &paste, &action)) dispatch(a, &action);
    CHECK("the stale fixture chain requires the normal synchronization warning", chooser_click(a, "su_apply") &&
          a->model.send->dlg == ZW_DLG_SYNC_GATE);
    CHECK("Send reviews the exact request amount and memo after owner acknowledgement", chooser_click(a, "sg_yes") &&
          a->model.send->dlg == ZW_DLG_CONFIRM && !strcmp(a->model.send->form.to[0].addr, SEND_Z0) &&
          !strcmp(a->model.send->form.to[0].amount, "0.125") && !strcmp(a->model.send->form.to[0].memo, memo));
}

static void check_receive_request_limits(struct app *a)
{
    a->screen = ZW_SCREEN_RECEIVE;
    a->model_dirty = true;
    render(a);
    fill_request_fields(a, "0", "unused");
    struct scene view = {.win = a->win, .t = a->tree, .ui = a->ui};
    char clip[1200] = "";
    CHECK("zero amount displays the owned address QR and hides request copy",
          !a->model.rcv.request_ready && receive_qr_matches(&view, SEND_Z0) && gui_tree_find(a->tree, "r_copyreq") < 0);
    CHECK("Copy address matches the zero-amount QR", chooser_click(a, "r_copy") &&
          gui_clipboard_get_text(a->win, clip, sizeof(clip)) == strlen(SEND_Z0) && !strcmp(clip, SEND_Z0));
    fill_request_fields(a, ".", "unused");
    CHECK("an incomplete decimal keeps the owned address QR", !a->model.rcv.request_ready &&
          receive_qr_matches(&view, SEND_Z0) && gui_tree_find(a->tree, "r_copyreq") < 0);
    fill_request_fields(a, "", "");
    CHECK("clearing the amount restores the raw address QR", !strcmp(gui_ui_get(a->ui, "receive.qr"), SEND_Z0));
    a->model.rcv.transparent = a->model.rcv.transparent_confirmed = true;
    snprintf(a->model.rcv.transparent_address, sizeof(a->model.rcv.transparent_address), "%s", SEND_T1);
    a->have_key = false;
    a->model_dirty = true;
    render(a);
    fill_request_fields(a, "0.00000001", "stale memo");
    CHECK("transparent request omits memo and preserves one zatoshi", a->model.rcv.request_ready &&
          !strcmp(gui_ui_get(a->ui, "receive.qr"), "zclassic:" SEND_T1 "?amt=0.00000001"));
    snprintf(a->model.chain.chain, sizeof(a->model.chain.chain), "test");
    render(a);
    CHECK("a mainnet address cannot produce a testnet request", !a->model.rcv.request_ready);
}

static void test_receive_payment_request(void)
{
    struct app a;
    struct node n;
    bool up = app_case_up(&a, &n, "rcv_request");
    CHECK("Receive payment request fixture starts", up);
    if (!up) return;
    check_receive_shortcut(&a);
    check_receive_to_send(&a);
    check_receive_request_limits(&a);
    CHECK("sharing and opening a request never submitted it", !zw_mock_saw(n.mock, "z_sendmany") &&
          !zw_mock_saw(n.mock, "sendpayment"));
    app_case_down(&a, &n);
}

static void test_receive_reconnect_ownership(void)
{
    struct zw_model m;
    zw_model_init(&m, ZW_PROFILE_ZCLASSICD);
    m.conn = ZW_CONN_ONLINE;
    m.profile = ZW_PROFILE_ZCLASSICD;
    m.have_chain = m.have_wallet = m.rcv.fresh = true;
    snprintf(m.chain.chain, sizeof(m.chain.chain), "main");
    m.port = 8232;
    m.bal = receive_row(SEND_Z1, ZW_ADDR_SAPLING);
    m.rcv.transparent = m.rcv.transparent_confirmed = true;
    snprintf(m.rcv.transparent_address, sizeof(m.rcv.transparent_address), "%s", SEND_T1);
    struct zw_result r = {.kind = ZW_Q_CHAIN, .profile = m.profile, .port = m.port,
                          .err = ZW_ERR_REFUSED, .generation = m.generation};
    uint32_t initial = m.generation;
    (void)zw_model_apply(&m, &r);
    CHECK("a refused connection retires the wallet session and retains the labeled offline balance",
          m.conn == ZW_CONN_REFUSED && m.generation != initial && m.wallet_cached && m.bal);
    r.err = ZW_OK;
    snprintf(r.chain.chain, sizeof(r.chain.chain), "main");
    CHECK("a late reply from the previous session cannot reconnect the wallet",
          !zw_model_apply(&m, &r) && m.conn == ZW_CONN_REFUSED);
    r.generation = m.generation;
    (void)zw_model_apply(&m, &r);
    CHECK("same-port chain response alone cannot publish a previous public destination",
          m.conn == ZW_CONN_ONLINE && !zw_receive_address(&m));
    m.rcv.transparent = false;
    CHECK("old private balance rows cannot supply a destination after reconnect", !zw_receive_address(&m));
    r.kind = ZW_Q_RECEIVE;
    snprintf(r.receive_addresses[0], sizeof(r.receive_addresses[0]), "%s", SEND_Z0);
    (void)zw_model_apply(&m, &r);
    const char *fresh = zw_receive_address(&m);
    CHECK("reconnected Receive displays the address from the new wallet read", fresh && !strcmp(fresh, SEND_Z0));
    zw_model_free(&m);
}

static void test_receive_qr(void)
{
    struct scene s = {0};
    zw_model_init(&s.m, ZW_PROFILE_Z23);
    s.m.conn = ZW_CONN_ONLINE;
    s.m.have_chain = true;
    snprintf(s.m.chain.chain, sizeof(s.m.chain.chain), "main");
    snprintf(s.m.rcv.fresh_z, sizeof(s.m.rcv.fresh_z), "%s", SEND_Z0);
    scene_render(&s, ZW_SCREEN_RECEIVE, 640, 420, 0.5f);
    CHECK("minimum Receive view paints whole modules and four quiet modules", receive_qr_matches(&s, SEND_Z0));
    snprintf(s.m.rcv.fresh_z, sizeof(s.m.rcv.fresh_z), "%s", SEND_Z1);
    zw_receive_publish(&s.m, s.ui);
    CHECK("repainting the same tree uses the newly displayed address", receive_qr_matches(&s, SEND_Z1));
    snprintf(s.m.chain.chain, sizeof(s.m.chain.chain), "test");
    scene_render(&s, ZW_SCREEN_RECEIVE, 640, 420, 1.5f);
    CHECK("switching networks hides the previous QR", !node_of(&s, "r_qr"));
    snprintf(s.m.chain.chain, sizeof(s.m.chain.chain), "main");
    s.m.conn = ZW_CONN_REFUSED;
    scene_render(&s, ZW_SCREEN_RECEIVE, 640, 420, 1.0f);
    CHECK("disconnecting hides the previous QR", !node_of(&s, "r_qr"));
    scene_free(&s);
}
static void test_receive_refuses(void)
{
    struct zw_model m;
    struct zw_balances *bal = receive_row(SEND_Z1, ZW_ADDR_SAPLING);
    zw_model_init(&m, ZW_PROFILE_Z23);
    m.bal = bal;
    m.rcv.fresh = true;
    CHECK("receive needs a balance list", bal != NULL);
    if (!bal) return;
    CHECK("offline receive address stays hidden", zw_receive_address(&m) == NULL);
    m.conn = ZW_CONN_ONLINE;
    CHECK("the wallet waits for its chain before sharing an address", !zw_receive_address(&m));
    m.have_chain = true;
    snprintf(m.chain.chain, sizeof(m.chain.chain), "main");
    CHECK("online receive address is the stored sapling",
          bal && zw_receive_address(&m) == bal->rows[0].addr &&
          zw_addr_check(bal->rows[0].addr) == ZW_AT_SAPLING);
    snprintf(m.rcv.fresh_z, sizeof(m.rcv.fresh_z), "%s", SEND_Z0);
    CHECK("a freshly issued address is the one to share",
          zw_receive_address(&m) == m.rcv.fresh_z);
    snprintf(m.chain.chain, sizeof(m.chain.chain), "test");
    CHECK("testnet hides both issued and funded mainnet addresses", !zw_receive_address(&m));
    snprintf(m.chain.chain, sizeof(m.chain.chain), "main");
    m.rcv.fresh_z[0] = '\0';
    snprintf(bal->rows[0].addr, sizeof(bal->rows[0].addr), "%s", SEND_T1);
    bal->rows[0].kind = ZW_ADDR_PUBLIC;
    CHECK("a public address is not a receive address", zw_receive_address(&m) == NULL);
    zw_model_free(&m);
}

static void test_create_owner_mode(void)
{
    struct zw_options o = {0};
    o.script[0] = 's';
    CHECK("scripted Receive cannot create addresses", !zw_receive_owner_mode(&o));
    o.script[0] = 0;
    o.shot[0] = 's';
    CHECK("screenshot Receive cannot create addresses", !zw_receive_owner_mode(&o));
    o.shot[0] = 0;
    o.bench[0] = 'b';
    CHECK("benchmark Receive cannot create addresses", !zw_receive_owner_mode(&o));
    o.bench[0] = 0;
    o.qa_frames = 1;
    CHECK("QA frames cannot create addresses", !zw_receive_owner_mode(&o));
    o.qa_frames = 0;
    o.backend = GUI_BACKEND_HEADLESS;
    CHECK("headless Receive cannot create addresses", !zw_receive_owner_mode(&o));
}

static void test_create_boundaries(struct node *n, struct zw_receive_request req)
{
    struct zw_result out = {0};
    struct json_value v = {0};
    CHECK("an ordinary RPC client cannot issue addresses",
          zw_rpc_call(n->rpc, "z_getnewaddress", "[\"sapling\"]", &v, &out.rpc) == ZW_ERR_RPC);
    CHECK("transparent issuance also requires the owner action",
          zw_rpc_call(n->rpc, "getnewaddress", "[]", &v, &out.rpc) == ZW_ERR_RPC &&
          !zw_mock_calls(n->mock, "getnewaddress"));
    n->opt.profile = ZW_PROFILE_RELEASE2;
    zw_create_address_run(n->rpc, &req, &out);
    CHECK("selected read-only Ironwood blocks issuance", out.err != ZW_OK);
    n->opt.profile = ZW_PROFILE_ZCLASSICD;
    req.port++;
    zw_create_address_run(n->rpc, &req, &out);
    CHECK("a changed endpoint blocks issuance", out.err != ZW_OK);
    req.port--;
    req.regtest = req.testnet = true;
    n->rpc->ep.regtest = n->rpc->ep.testnet = true;
    zw_create_address_run(n->rpc, &req, &out);
    CHECK("reported chain and selected network flags must agree", out.err != ZW_OK);
    req.regtest = req.testnet = false;
    n->rpc->ep.regtest = n->rpc->ep.testnet = false;
    write_file(n->dir, "getblockchaininfo.json", "{\"chain\":\"ironwood-rel2\",\"blocks\":1}");
    zw_create_address_run(n->rpc, &req, &out);
    CHECK("same-endpoint chain change prevents issuance", out.err != ZW_OK);
    CHECK("all refused paths leave the wallet untouched", !zw_mock_calls(n->mock, "z_getnewaddress"));
    json_free(&v);
}

static void test_public_refresh(struct node *n, struct zw_model *m)
{
    struct zw_result r = {.generation = m->generation};
    m->rcv.transparent = true;
    zw_receive_forget(&m->rcv, true);
    CHECK("refresh hides the previously issued address until confirmed", !zw_receive_address(m));
    snprintf(r.checked_transparent, sizeof(r.checked_transparent), "%s", SEND_T1);
    write_file(n->dir, "getaddressesbyaccount.json", "[\"" SEND_T1 "\"]");
    (void)zw_query_run(n->rpc, ZW_Q_RECEIVE, &r);
    CHECK("refresh restores the same address only after the wallet lists it",
          zw_model_apply(m, &r) && zw_receive_address(m) && !strcmp(zw_receive_address(m), SEND_T1));
    write_file(n->dir, "getaddressesbyaccount.json", "[]");
    (void)zw_query_run(n->rpc, ZW_Q_RECEIVE, &r);
    CHECK("an address removed from the wallet disappears from QR and copy",
          zw_model_apply(m, &r) && !zw_receive_address(m) && !m->rcv.transparent_address[0]);
}

static void test_transparent_issue(struct node *n, struct zw_model *m, struct zw_receive_request req)
{
    req.transparent = true;
    m->rcv.transparent = true;
    struct zw_result out = { .generation = m->generation };
    CHECK("selecting transparent shows no private address and issues no RPC",
          !zw_receive_address(m) && !zw_mock_calls(n->mock, "getnewaddress"));
    write_file(n->dir, "getnewaddress.json", "\"" SEND_T1 "\"");
    zw_create_address_run(n->rpc, &req, &out);
    CHECK("owner issue uses one parameterless getnewaddress request",
          out.err == ZW_OK && zw_mock_calls(n->mock, "getnewaddress") == 1 &&
          zw_mock_saw(n->mock, "\"getnewaddress\",\"params\":[]"));
    CHECK("only this network's issued public address is displayed",
          zw_model_apply(m, &out) && zw_receive_address(m) && !strcmp(zw_receive_address(m), SEND_T1) &&
          !zw_receive_transparent_valid(SEND_T1, true));
    m->rcv.transparent = false;
    CHECK("returning to private restores its original address",
          zw_receive_address(m) && !strcmp(zw_receive_address(m), SEND_Z1));
    write_file(n->dir, "getnewaddress.json", "\"" SEND_Z1 "\"");
    zw_create_address_run(n->rpc, &req, &out);
    CHECK("a private address returned to a public issuance is rejected",
          out.err == ZW_ERR_BAD_REPLY && !out.issued_transparent[0]);
    test_public_refresh(n, m);
    zw_receive_forget(&m->rcv, false);
    CHECK("a rebind forgets the previous public destination", !m->rcv.transparent_address[0]);
}

static void test_add_private(struct node *n, struct zw_model *m, struct zw_receive_request req)
{
    struct zw_result r = {.generation = m->generation};
    (void)zw_query_run(n->rpc, ZW_Q_RECEIVE, &r);
    (void)zw_model_apply(m, &r);
    CHECK("only a verified private address offers another private address",
          zw_receive_can_add_private(m) && !zw_receive_can_create(m));
    snprintf(req.previous_private, sizeof(req.previous_private), "%s", SEND_Z1);
    size_t before = zw_mock_calls(n->mock, "z_getnewaddress");
    write_file(n->dir, "z_listaddresses.json", "[]");
    zw_create_address_run(n->rpc, &req, &r);
    CHECK("a previously displayed address removed from the wallet cannot authorize issuance",
          r.err != ZW_OK && (size_t)zw_mock_calls(n->mock, "z_getnewaddress") == before);
    write_file(n->dir, "z_listaddresses.json", "[\"" SEND_Z1 "\"]");
    write_file(n->dir, "z_getnewaddress.json", "\"" SEND_Z1 "\"");
    zw_create_address_run(n->rpc, &req, &r);
    CHECK("a duplicate returned as a new private address is rejected", r.err == ZW_ERR_BAD_REPLY);
    write_file(n->dir, "z_getnewaddress.json", "\"" SEND_Z0 "\"");
    m->rcv.creating = true;
    CHECK("no prior address can be shared while a new address is being issued", !zw_receive_address(m));
    zw_create_address_run(n->rpc, &req, &r);
    CHECK("the explicit additional request issues exactly once and waits for the refreshed roster",
          r.err == ZW_OK && (size_t)zw_mock_calls(n->mock, "z_getnewaddress") == before + 2 &&
          zw_model_apply(m, &r) && !zw_receive_address(m));
    write_file(n->dir, "z_listaddresses.json", "[\"" SEND_Z1 "\",\"" SEND_Z0 "\"]");
    (void)zw_query_run(n->rpc, ZW_Q_RECEIVE, &r);
    (void)zw_model_apply(m, &r);
    const char *shown = zw_receive_address(m);
    CHECK("the new selection and both owned destinations survive the roster refresh",
          shown && !strcmp(shown, SEND_Z0) && m->rcv.count == 2 && zw_receive_roster_has(&m->rcv, SEND_Z1));
    zw_receive_forget(&m->rcv, false);
}

static void test_create_roster(struct node *n, const struct zw_receive_request *req)
{
    struct zw_result out = {0};
    write_file(n->dir, "z_listaddresses.json", "[\"not-an-address\"]");
    zw_create_address_run(n->rpc, req, &out);
    CHECK("malformed roster cannot authorize creation", out.err == ZW_ERR_BAD_REPLY);
    write_file(n->dir, "z_listaddresses.json",
               "[\"zregtestsapling19s49yhtrvew3m448t42ygurg9kwqju46hx89t5acdydt5pjnggpfa2vhhw44tnytkdx72zg4t0h\"]");
    zw_create_address_run(n->rpc, req, &out);
    CHECK("wrong-network Sapling roster cannot authorize creation",
          out.err == ZW_ERR_BAD_REPLY && !zw_mock_calls(n->mock, "z_getnewaddress"));
    write_file(n->dir, "z_listaddresses.json", "[]");
    write_file(n->dir, "z_getnewaddress.err", "-13 Wallet locked");
    zw_create_address_run(n->rpc, req, &out);
    CHECK("the daemon's lock refusal survives issuance", out.err == ZW_ERR_RPC && out.rpc.code == -13);
    char path[256];
    snprintf(path, sizeof(path), "%s/z_getnewaddress.err", n->dir);
    (void)remove(path);
}

static void test_receive_expired_click(struct node *n, const struct zw_model *model)
{
    struct app a = { .tree = gui_tree_new(), .screen = ZW_SCREEN_RECEIVE, .model = *model,
                     .receive_generation = model->generation };
    char err[96];
    a.model.have_info = a.model.info.reports_encryption = true;
    a.model.info.unlocked_until = wall_s() - 1;
    a.model.now_s = a.model.info.unlocked_until - 1;
    CHECK("Receive expiry fixture has a tree", a.tree != NULL);
    if (!a.tree) return;
    zw_shell_build(a.tree, &a.model, a.screen);
    CHECK("Receive offers creation in the last unlocked frame",
          gui_tree_end(a.tree, err, sizeof(err)) && gui_tree_find(a.tree, "r_create") >= 0);
    a.worker = zw_worker_start(NULL, &n->opt);
    CHECK("Receive expiry fixture has a worker", a.worker != NULL);
    struct gui_action act = { .name = "receive.create" };
    dispatch(&a, &act);
    CHECK("the owner click checks expiry before queueing issuance", !a.model.rcv.creating &&
          a.model.now_s >= a.model.info.unlocked_until && !zw_mock_calls(n->mock, "z_getnewaddress"));
    if (a.worker) zw_worker_stop(a.worker);
    gui_tree_free(a.tree);
    struct zw_result r = {0};
    write_file(n->dir, "getinfo.json", "[]");
    (void)zw_query_run(n->rpc, ZW_Q_INFO, &r);
    (void)zw_model_apply(&a.model, &r);
    CHECK("a malformed getinfo preserves the prior lock",
          r.err == ZW_ERR_BAD_REPLY && zw_beta15_locked(&a.model, wall_s()));
}

static void z23_arm(struct zw_model *m, bool testnet, const char *chain)
{
    zw_model_init(m, ZW_PROFILE_Z23);
    m->owner_interactive = true;
    m->conn = ZW_CONN_ONLINE;
    m->port = 18232;
    snprintf(m->datadir, sizeof(m->datadir), "%s", TMP "/z23-arm");
    m->have_wallet = true;
    m->wallet.known = true;
    m->have_chain = true;
    m->testnet = testnet;
    snprintf(m->chain.chain, sizeof(m->chain.chain), "%s", chain);
    m->rcv.lookup_done = true;
}

static void z23_roster(struct zw_receive *r, const char *address)
{
    zw_receive_forget(r, false);
    r->lookup_done = true;
    r->roster = calloc(1, sizeof(*r->roster));
    if (!r->roster) return;
    snprintf(r->roster[0], sizeof(r->roster[0]), "%s", address);
    snprintf(r->selected, sizeof(r->selected), "%s", address);
    r->count = 1;
}

static void test_z23_receive_gates(void)
{
    struct zw_model m;
    z23_arm(&m, false, "main");
    CHECK("native Z23 mainnet can issue and create",
          zw_receive_can_issue(&m) && zw_receive_can_create(&m));
    z23_roster(&m.rcv, SEND_Z0);
    CHECK("native Z23 mainnet can add a private address",
          zw_receive_can_add_private(&m) && !zw_receive_can_create(&m));
    m.wallet.locked = true;
    CHECK("a locked native Z23 wallet cannot issue", !zw_receive_can_issue(&m));
    m.wallet.locked = false;
    m.conn = ZW_CONN_REFUSED;
    CHECK("an offline native Z23 wallet cannot issue", !zw_receive_can_issue(&m));
    m.conn = ZW_CONN_ONLINE;
    snprintf(m.chain.chain, sizeof(m.chain.chain), "test");
    CHECK("native Z23 refuses a chain that is not the selected network", !zw_receive_can_issue(&m));
    snprintf(m.chain.chain, sizeof(m.chain.chain), "main");
    m.profile = ZW_PROFILE_RELEASE2;
    CHECK("Ironwood cannot issue a receive address", !zw_receive_can_issue(&m));
    zw_model_free(&m);
    z23_arm(&m, true, "test");
    CHECK("native Z23 testnet can issue and create",
          zw_receive_can_issue(&m) && zw_receive_can_create(&m));
    z23_roster(&m.rcv, ZW_TESTNET_Z);
    CHECK("native Z23 testnet can add a private address",
          zw_receive_can_add_private(&m) && !zw_receive_can_create(&m));
    zw_model_free(&m);
}

static bool z23_ready(struct node *n, struct zw_model *m, const char *tag, bool testnet)
{
    memset(n, 0, sizeof(*n));
    zw_model_init(m, ZW_PROFILE_Z23);
    if (!node_start(n, NULL, tag)) return false;
    n->opt.profile = ZW_PROFILE_Z23;
    n->opt.public_testnet = testnet;
    write_file(n->dir, "getblockchaininfo.json",
               testnet ? "{\"chain\":\"test\",\"blocks\":1}" : "{\"chain\":\"main\",\"blocks\":1}");
    write_file(n->dir, "z_listaddresses.json", "[]");
    struct zw_result r = {0};
    bool up = zw_query_run(n->rpc, ZW_Q_CHAIN, &r) == ZW_OK;
    if (up) up = zw_model_apply(m, &r);
    else zw_result_release(&r);
    m->owner_interactive = true;
    m->have_wallet = true;
    m->wallet.known = true;
    m->rcv.lookup_done = true;
    return up && m->profile == ZW_PROFILE_Z23 && m->testnet == testnet &&
           zw_receive_can_issue(m) && zw_receive_can_create(m);
}

static void z23_request(struct zw_receive_request *req, const struct zw_model *m)
{
    memset(req, 0, sizeof(*req));
    snprintf(req->datadir, sizeof(req->datadir), "%s", m->datadir);
    snprintf(req->chain, sizeof(req->chain), "%s", m->chain.chain);
    req->port = m->port;
    req->profile = m->profile;
    req->testnet = m->testnet;
    req->regtest = m->regtest;
}

static void test_z23_sapling(struct node *n, struct zw_model *m, const char *address)
{
    struct zw_receive_request req;
    struct zw_result out = { .generation = m->generation };
    z23_request(&req, m);
    char body[128];
    snprintf(body, sizeof(body), "\"%s\"", address);
    write_file(n->dir, "z_getnewaddress.json", body);
    m->rcv.creating = true;
    zw_create_address_run(n->rpc, &req, &out);
    int net = zw_receive_network_index(req.chain);
    bool issued = out.err == ZW_OK && out.profile == ZW_PROFILE_Z23 && net >= 0 &&
                  !strcmp(out.receive_addresses[net], address) &&
                  zw_mock_saw(n->mock, "\"z_getnewaddress\",\"params\":[\"sapling\"]");
    if (!issued) zw_result_release(&out);
    bool shown = issued && zw_model_apply(m, &out) && zw_receive_address(m) &&
                 !strcmp(zw_receive_address(m), address);
    CHECK("native Z23 creates a Sapling receive address", shown);
}

static void test_z23_additional(struct node *n, struct zw_model *m, const char *first, const char *second)
{
    char listed[220];
    snprintf(listed, sizeof(listed), "[\"%s\"]", first);
    write_file(n->dir, "z_listaddresses.json", listed);
    struct zw_result roster = { .generation = m->generation };
    enum zw_err e = zw_query_run(n->rpc, ZW_Q_RECEIVE, &roster);
    bool refreshed = e == ZW_OK && zw_model_apply(m, &roster);
    if (e != ZW_OK) zw_result_release(&roster);
    CHECK("the owned Sapling roster is ready for another address",
          refreshed && zw_receive_can_add_private(m));
    struct zw_receive_request req;
    struct zw_result out = { .generation = m->generation };
    z23_request(&req, m);
    snprintf(req.previous_private, sizeof(req.previous_private), "%s", first);
    char body[128];
    snprintf(body, sizeof(body), "\"%s\"", second);
    write_file(n->dir, "z_getnewaddress.json", body);
    unsigned before = zw_mock_calls(n->mock, "z_getnewaddress");
    m->rcv.creating = true;
    zw_create_address_run(n->rpc, &req, &out);
    int net = zw_receive_network_index(req.chain);
    bool issued = out.err == ZW_OK && out.profile == ZW_PROFILE_Z23 && net >= 0 &&
                  !strcmp(out.receive_addresses[net], second) &&
                  (unsigned)zw_mock_calls(n->mock, "z_getnewaddress") == before + 1;
    if (!issued) zw_result_release(&out);
    bool hidden = issued && zw_model_apply(m, &out) && !zw_receive_address(m);
    CHECK("native Z23 adds a distinct private address", issued && hidden);
}

static void test_z23_transparent(struct node *n, struct zw_model *m, const char *pub)
{
    struct zw_receive_request req;
    struct zw_result out = { .generation = m->generation };
    z23_request(&req, m);
    req.transparent = true;
    m->rcv.transparent = true;
    char body[80];
    snprintf(body, sizeof(body), "\"%s\"", pub);
    write_file(n->dir, "getnewaddress.json", body);
    m->rcv.creating = true;
    zw_create_address_run(n->rpc, &req, &out);
    bool issued = out.err == ZW_OK && out.profile == ZW_PROFILE_Z23 &&
                  !strcmp(out.issued_transparent, pub) &&
                  zw_receive_transparent_valid(pub, m->testnet) &&
                  zw_mock_saw(n->mock, "\"getnewaddress\",\"params\":[]");
    if (!issued) zw_result_release(&out);
    bool shown = issued && zw_model_apply(m, &out) && zw_receive_address(m) &&
                 !strcmp(zw_receive_address(m), pub);
    CHECK("native Z23 creates a transparent receive address", shown);
}

static bool z23_own(struct node *n, struct zw_model *m, const char *pub, const char *body, struct zw_result *out)
{
    write_file(n->dir, "z_listaddresses.json", "[]");
    write_file(n->dir, "validateaddress.json", body);
    memset(out, 0, sizeof(*out));
    snprintf(out->checked_transparent, sizeof(out->checked_transparent), "%s", pub);
    enum zw_err e = zw_q_receive_run(n->rpc, out);
    out->kind = ZW_Q_RECEIVE;
    out->err = e;
    out->generation = m->generation;
    out->profile = m->profile;
    out->port = m->port;
    out->testnet = m->testnet;
    out->regtest = m->regtest;
    snprintf(out->datadir, sizeof(out->datadir), "%s", m->datadir);
    return e == ZW_OK && out->public_list_read;
}

static void test_z23_own_show(struct node *n, struct zw_model *m, const char *pub)
{
    m->rcv.transparent = true;
    snprintf(m->rcv.transparent_address, sizeof(m->rcv.transparent_address), "%s", pub);
    struct zw_result out;
    bool read = z23_own(n, m, pub, "{\"isvalid\":true,\"ismine\":true}", &out);
    bool owned = read && out.public_address_owned;
    unsigned legacy = zw_mock_calls(n->mock, "getaddressesbyaccount");
    bool shown = false;
    if (read) shown = zw_model_apply(m, &out) && zw_receive_address(m) &&
                      !strcmp(zw_receive_address(m), pub) && owned && legacy == 0;
    else zw_result_release(&out);
    CHECK("Z23 validateaddress ismine shows the transparent address", shown);
}

static void test_z23_own_hide(struct node *n, struct zw_model *m, const char *pub)
{
    m->rcv.transparent = true;
    m->rcv.transparent_confirmed = true;
    snprintf(m->rcv.transparent_address, sizeof(m->rcv.transparent_address), "%s", pub);
    struct zw_result out;
    bool read = z23_own(n, m, pub, "{\"isvalid\":true,\"ismine\":false}", &out);
    bool mine = read && out.public_address_owned;
    bool hidden = false;
    if (read) hidden = !mine && zw_model_apply(m, &out) && !m->rcv.transparent_address[0] &&
                       !zw_receive_address(m);
    else zw_result_release(&out);
    CHECK("Z23 validateaddress ismine false hides the transparent address", hidden);
}

static void test_z23_locked(struct node *n, struct zw_model *m, bool transparent)
{
    static const char locked[] = "\"Error: wallet is locked - run walletunlock before creating addresses\"";
    struct zw_receive_request req;
    struct zw_result out = { .generation = m->generation };
    z23_request(&req, m);
    req.transparent = transparent;
    m->rcv.transparent = transparent;
    m->rcv.creating = true;
    if (!transparent) write_file(n->dir, "z_listaddresses.json", "[]");
    write_file(n->dir, transparent ? "getnewaddress.json" : "z_getnewaddress.json", locked);
    zw_create_address_run(n->rpc, &req, &out);
    int net = zw_receive_network_index(req.chain);
    bool refused = out.err == ZW_ERR_RPC && out.rpc.code == -13 && !out.issued_transparent[0] &&
                   net >= 0 && !out.receive_addresses[net][0];
    if (out.err != ZW_ERR_RPC) zw_result_release(&out);
    bool applied = refused && zw_model_apply(m, &out) && m->rcv.create_locked && !zw_receive_address(m);
    CHECK(transparent ? "locked Z23 getnewaddress is not an address" :
                        "locked Z23 z_getnewaddress is not an address", applied);
}

static void test_z23_issue_network(bool testnet, const char *tag, const char *first, const char *second,
                                   const char *pub)
{
    struct node n;
    struct zw_model m;
    bool ready = z23_ready(&n, &m, tag, testnet);
    CHECK(testnet ? "Z23 testnet can create receive addresses" : "Z23 mainnet can create receive addresses", ready);
    if (!ready) {
        zw_model_free(&m);
        node_stop(&n);
        return;
    }
    test_z23_sapling(&n, &m, first);
    test_z23_additional(&n, &m, first, second);
    test_z23_transparent(&n, &m, pub);
    test_z23_own_show(&n, &m, pub);
    test_z23_own_hide(&n, &m, pub);
    test_z23_locked(&n, &m, false);
    test_z23_locked(&n, &m, true);
    zw_model_free(&m);
    node_stop(&n);
}

static void test_z23_refuse_once(struct node *n, struct zw_receive_request req, const char *label)
{
    struct zw_result out = {0};
    unsigned z = zw_mock_calls(n->mock, "z_getnewaddress");
    unsigned t = zw_mock_calls(n->mock, "getnewaddress");
    zw_create_address_run(n->rpc, &req, &out);
    bool quiet = out.err != ZW_OK && (unsigned)zw_mock_calls(n->mock, "z_getnewaddress") == z &&
                 (unsigned)zw_mock_calls(n->mock, "getnewaddress") == t;
    CHECK(label, quiet);
}

static bool legacy_located(struct node *n, struct zw_model *m, const char *tag)
{
    memset(n, 0, sizeof(*n));
    zw_model_init(m, ZW_PROFILE_ZCLASSICD);
    if (!legacy_start(n, NULL, tag, "rpcuser=a\nrpcpassword=pw\n", "a:pw")) return false;
    write_file(n->dir, "getblockchaininfo.json", "{\"chain\":\"main\",\"blocks\":1}");
    struct zw_result r = {0};
    bool up = zw_query_run(n->rpc, ZW_Q_CHAIN, &r) == ZW_OK;
    if (up) up = zw_model_apply(m, &r);
    else zw_result_release(&r);
    return up && m->profile == ZW_PROFILE_ZCLASSICD;
}

static void test_z23_profile_pairs(struct node *z23n, const struct zw_model *mz, struct node *leg,
                                   const struct zw_model *ml)
{
    struct zw_receive_request req;
    z23_request(&req, mz);
    req.profile = ZW_PROFILE_ZCLASSICD;
    test_z23_refuse_once(z23n, req, "a zclassicd click cannot mint on a Z23 node");
    req.profile = ZW_PROFILE_RELEASE2;
    test_z23_refuse_once(z23n, req, "Ironwood cannot mint on a Z23 node");
    enum zw_profile saved = z23n->opt.profile;
    z23n->opt.profile = ZW_PROFILE_RELEASE2;
    req.profile = ZW_PROFILE_Z23;
    test_z23_refuse_once(z23n, req, "a read-only Ironwood selection blocks Z23 issuance");
    z23n->opt.profile = saved;
    z23_request(&req, ml);
    req.profile = ZW_PROFILE_Z23;
    test_z23_refuse_once(leg, req, "a Z23 click cannot mint on zclassicd");
    req.profile = ZW_PROFILE_RELEASE2;
    test_z23_refuse_once(leg, req, "Ironwood cannot mint on zclassicd");
}

static void test_z23_profile_refuse(void)
{
    struct node z23n, leg;
    struct zw_model mz, ml;
    bool zready = z23_ready(&z23n, &mz, "z23_refuse", false);
    bool lready = legacy_located(&leg, &ml, "z23_refuse_leg");
    CHECK("cross-profile fixtures start", zready && lready);
    if (zready && lready) test_z23_profile_pairs(&z23n, &mz, &leg, &ml);
    zw_model_free(&mz);
    zw_model_free(&ml);
    node_stop(&z23n);
    node_stop(&leg);
}

static void test_z23_receive(void)
{
    test_z23_receive_gates();
    test_z23_issue_network(false, "z23rcv_mn", SEND_Z1, SEND_Z0, SEND_T1);
    test_z23_issue_network(true, "z23rcv_tn", ZW_TESTNET_Z, ZW_TESTNET_Z2, ZW_TESTNET_TPUB);
    test_z23_profile_refuse();
}

static void test_receive_create(void)
{
    struct node n;
    bool ready = legacy_start(&n, NULL, "owner_receive", "rpcuser=a\nrpcpassword=pw\n", "a:pw");
    CHECK("owner address creation fixture starts", ready);
    if (!ready) { node_stop(&n); return; }
    struct zw_result out = {0};
    struct zw_model m;
    zw_model_init(&m, ZW_PROFILE_ZCLASSICD);
    write_file(n.dir, "getblockchaininfo.json", "{\"chain\":\"main\",\"blocks\":1}");
    write_file(n.dir, "z_listaddresses.json", "[]");
    write_file(n.dir, "z_getnewaddress.json", "\"" SEND_Z1 "\"");
    (void)zw_query_run(n.rpc, ZW_Q_CHAIN, &out);
    (void)zw_model_apply(&m, &out);
    (void)zw_query_run(n.rpc, ZW_Q_RECEIVE, &out);
    (void)zw_model_apply(&m, &out);
    m.have_wallet = m.wallet.known = true;
    CHECK("opening empty Receive never creates an address", !zw_mock_calls(n.mock, "z_getnewaddress"));
    CHECK("owner action absent in an automated session", !zw_receive_can_create(&m));
    m.owner_interactive = true;
    CHECK("an owner can request the first private address", zw_receive_can_create(&m));
    test_receive_expired_click(&n, &m);
    struct zw_receive_request req = { .port = n.port, .profile = ZW_PROFILE_ZCLASSICD };
    snprintf(req.chain, sizeof(req.chain), "main");
    snprintf(req.datadir, sizeof(req.datadir), "%s", m.datadir);
    test_create_boundaries(&n, req);
    write_file(n.dir, "getblockchaininfo.json", "{\"chain\":\"main\",\"blocks\":1}");
    test_create_roster(&n, &req);
    m.rcv.creating = true;
    m.conn = ZW_CONN_REFUSED;
    out.kind = ZW_Q_CREATE_ADDRESS;
    out.err = ZW_ERR_REFUSED;
    CHECK("a disconnected completion permits a fresh lookup after reconnect",
          zw_model_apply(&m, &out) && !m.rcv.creating && !m.rcv.lookup_done);
    m.conn = ZW_CONN_ONLINE;
    (void)zw_query_run(n.rpc, ZW_Q_RECEIVE, &out);
    (void)zw_model_apply(&m, &out);
    CHECK("the reconnected empty wallet can request creation", zw_receive_can_create(&m));
    m.rcv.creating = true;
    CHECK("a pending creation prevents a second click", !zw_receive_can_create(&m));
    zw_create_address_run(n.rpc, &req, &out);
    CHECK("explicit issuance requests one Sapling address",
          out.err == ZW_OK && zw_mock_calls(n.mock, "z_getnewaddress") == 2 &&
          zw_mock_saw(n.mock, "\"z_getnewaddress\",\"params\":[\"sapling\"]"));
    CHECK("the successful result is visible on Receive", zw_model_apply(&m, &out) &&
          zw_receive_address(&m) && !strcmp(zw_receive_address(&m), SEND_Z1));
    write_file(n.dir, "z_listaddresses.json", "[\"" SEND_Z1 "\"]");
    zw_create_address_run(n.rpc, &req, &out);
    CHECK("a now-owned address prevents a second issuance",
          out.err == ZW_OK && zw_mock_calls(n.mock, "z_getnewaddress") == 2 && !zw_receive_can_create(&m));
    test_transparent_issue(&n, &m, req);
    test_add_private(&n, &m, req);
    node_stop(&n);
}

static void test_receive_unfunded(void)
{
    struct node n;
    bool ready = node_start(&n, NULL, "receive_unfunded");
    CHECK("unfunded address fixture starts", ready);
    if (!ready) { node_stop(&n); return; }
    struct zw_model m;
    struct zw_result r = {0};
    zw_model_init(&m, ZW_PROFILE_Z23);
    write_file(n.dir, "getblockchaininfo.json", "{\"chain\":\"main\",\"blocks\":1}");
    (void)zw_query_run(n.rpc, ZW_Q_CHAIN, &r);
    (void)zw_model_apply(&m, &r);
    write_file(n.dir, "z_listaddresses.json",
               "[\"zregtestsapling19s49yhtrvew3m448t42ygurg9kwqju46hx89t5acdydt5pjnggpfa2vhhw44tnytkdx72zg4t0h\","
               "\"" SEND_T1 "\",\"" SEND_Z1 "\"]");
    m.testnet = true;
    (void)zw_query_run(n.rpc, ZW_Q_RECEIVE, &r);
    r.testnet = true;
    CHECK("the observed main chain selects the receive prefix even if the locator flags testnet",
          r.err == ZW_OK && zw_model_apply(&m, &r) && zw_receive_address(&m));
    m.testnet = false;
    CHECK("a wallet-owned Sapling address can receive without unspent notes",
          !m.bal && zw_receive_address(&m) && !strcmp(zw_receive_address(&m), SEND_Z1));
    write_file(n.dir, "z_listaddresses.json", "[]");
    (void)zw_query_run(n.rpc, ZW_Q_RECEIVE, &r);
    r.port++;
    CHECK("a different endpoint cannot replace the displayed address",
          !zw_model_apply(&m, &r) && zw_receive_address(&m));
    r.port--;
    CHECK("a successful empty lookup clears the old address",
          zw_model_apply(&m, &r) && !zw_receive_address(&m) && !m.rcv.lookup_failed);
    write_file(n.dir, "z_listaddresses.json", "{}");
    CHECK("a malformed listing reports an unavailable lookup",
          zw_query_run(n.rpc, ZW_Q_RECEIVE, &r) == ZW_ERR_BAD_REPLY &&
          zw_model_apply(&m, &r) && m.rcv.lookup_failed && m.conn == ZW_CONN_ONLINE);
    write_file(n.dir, "z_listaddresses.json", "[\"" SEND_Z1 "\"]");
    (void)zw_query_run(n.rpc, ZW_Q_RECEIVE, &r);
    (void)zw_model_apply(&m, &r);
    (void)zw_query_run(n.rpc, ZW_Q_CHAIN, &r);
    r.port++;
    CHECK("a normal endpoint handover retires the previous wallet's receive address",
          zw_model_apply(&m, &r) && !m.rcv.lookup_done && !zw_receive_address(&m));
    zw_model_free(&m);
    node_stop(&n);
}

static bool receive_copied(struct scene *s, const char *want)
{
    const struct gui_node *n = node_of(s, "r_address");
    struct gui_action act;
    struct gui_event click = { .type = GUI_EV_MOUSE_BUTTON };
    struct gui_event key = { .type = GUI_EV_KEY, .mods = GUI_MOD_CTRL };
    char clip[128];
    size_t nclip;
    if (!n || !(n->flags & GUI_F_FOCUSABLE) || !(n->flags & GUI_F_SELECTABLE)) return false;
    click.button.x = n->frame.x + n->frame.w / 2;
    click.button.y = n->frame.y + n->frame.h / 2;
    click.button.button = 1;
    click.button.down = true;
    click.button.clicks = 1;
    (void)gui_ui_event(s->ui, &click, &act);
    if (strcmp(s->ui->focus, "r_address") != 0) return false;
    key.key.key = GUI_KEY_C;
    key.key.down = true;
    (void)gui_ui_event(s->ui, &key, &act);
    nclip = gui_clipboard_get_text(s->win, clip, sizeof(clip));
    return nclip == strlen(want) && !strcmp(clip, want);
}

static void test_receive_network_switch(void)
{
    struct scene s = {0};
    zw_model_init(&s.m, ZW_PROFILE_Z23);
    s.m.conn = ZW_CONN_ONLINE;
    s.m.have_chain = true;
    snprintf(s.m.chain.chain, sizeof(s.m.chain.chain), "main");
    snprintf(s.m.rcv.fresh_z, sizeof(s.m.rcv.fresh_z), "%s", SEND_Z0);
    scene_render(&s, ZW_SCREEN_RECEIVE, 1100, 720, 1.0f);
    CHECK("mainnet publishes the cached receive address",
          !strcmp(gui_ui_get(s.ui, "receive.address"), SEND_Z0));
    snprintf(s.m.chain.chain, sizeof(s.m.chain.chain), "ironwood");
    scene_render(&s, ZW_SCREEN_RECEIVE, 1100, 720, 1.0f);
    CHECK("switch to Ironwood clears the selectable Sapling address",
          !strcmp(gui_ui_get(s.ui, "receive.address"), "") && !node_of(&s, "r_copy"));
    CHECK("Ironwood explains private receive availability",
          strstr(gui_ui_get(s.ui, "receive.note"), "Ironwood") != NULL);
    snprintf(s.m.chain.chain, sizeof(s.m.chain.chain), "main");
    zw_receive_publish(&s.m, s.ui);
    CHECK("switch back restores the mainnet receive address",
          !strcmp(gui_ui_get(s.ui, "receive.address"), SEND_Z0));
    scene_free(&s);
}

static void test_receive_copy_button(struct scene *s, const char *want)
{
    struct app a = { .ui = s->ui, .win = s->win, .model = s->m, .screen = ZW_SCREEN_RECEIVE };
    const struct gui_node *button = node_of(s, "r_copy");
    CHECK("Receive offers a Copy address button", button != NULL);
    if (!button) return;
    struct gui_event click = { .type = GUI_EV_MOUSE_BUTTON };
    click.button.x = button->frame.x + button->frame.w / 2;
    click.button.y = button->frame.y + button->frame.h / 2;
    click.button.button = click.button.clicks = 1;
    click.button.down = true;
    struct gui_action act = {0};
    (void)gui_ui_event(s->ui, &click, &act);
    click.button.down = false;
    CHECK("one click emits the Receive copy action",
          gui_ui_event(s->ui, &click, &act) && !strcmp(act.name, "receive.copy"));
    char clip[128];
    (void)gui_clipboard_set_text(s->win, "prior", 5);
    dispatch(&a, &act);
    CHECK("Copy address writes the entire displayed payment address",
          gui_clipboard_get_text(s->win, clip, sizeof(clip)) == strlen(want) && !strcmp(clip, want));
    (void)gui_clipboard_set_text(s->win, "prior", 5);
    snprintf(a.model.rcv.fresh_z, sizeof(a.model.rcv.fresh_z), "%s", SEND_Z0);
    dispatch(&a, &act);
    CHECK("a queued copy cannot substitute a newly selected address",
          gui_clipboard_get_text(s->win, clip, sizeof(clip)) == 5 && !strcmp(clip, "prior"));
    uint64_t online_key = zw_structure_key(&a.model, a.screen);
    snprintf(a.model.chain.chain, sizeof(a.model.chain.chain), "ironwood-rel2");
    a.model.have_chain = true;
    dispatch(&a, &act);
    CHECK("switching to Ironwood removes Copy and preserves the clipboard",
          zw_structure_key(&a.model, a.screen) != online_key &&
          !zw_receive_address(&a.model) &&
          gui_clipboard_get_text(s->win, clip, sizeof(clip)) == 5 && !strcmp(clip, "prior"));
}

static void test_locked_transparent_receive(void)
{
    struct scene s = {0};
    zw_model_init(&s.m, ZW_PROFILE_ZCLASSICD);
    s.m.conn = ZW_CONN_ONLINE;
    s.m.port = 18232;
    snprintf(s.m.datadir, sizeof(s.m.datadir), "%s", TMP);
    snprintf(s.m.chain.chain, sizeof(s.m.chain.chain), "main");
    s.m.have_chain = s.m.have_info = s.m.have_wallet = s.m.wallet.known = true;
    s.m.owner_interactive = s.m.rcv.transparent = s.m.info.reports_encryption = true;
    s.m.info.unlocked_until = NOW_S + 1;
    scene_render(&s, ZW_SCREEN_RECEIVE, 1100, 720, 1.0f);
    CHECK("unlocked transparent mode offers a new address", node_of(&s, "r_create") != NULL);
    s.m.info.unlocked_until = 0;
    scene_render(&s, ZW_SCREEN_RECEIVE, 1100, 720, 1.0f);
    CHECK("locking an empty transparent view replaces the create prompt with a lock notice",
          !node_of(&s, "r_create") && strstr(gui_ui_get(s.ui, "receive.note"), "wallet is locked"));
    snprintf(s.m.rcv.transparent_address, sizeof(s.m.rcv.transparent_address), "%s", SEND_T1);
    s.m.rcv.transparent_confirmed = true;
    scene_render(&s, ZW_SCREEN_RECEIVE, 1100, 720, 1.0f);
    CHECK("a confirmed transparent address remains visible and copyable while locked",
          !strcmp(gui_ui_get(s.ui, "receive.address"), SEND_T1) && receive_copied(&s, SEND_T1) &&
          strstr(gui_ui_get(s.ui, "receive.note"), "publicly visible"));
    scene_free(&s);
}

static void test_receive_screen(void)
{
    struct scene s = {0};
    const char *shown;
    const char *note;
    const char *want;
    zw_model_init(&s.m, ZW_PROFILE_Z23);
    s.m.conn = ZW_CONN_ONLINE;
    s.m.bal = receive_row(SEND_T1, ZW_ADDR_PUBLIC);
    s.m.rcv.fresh = true;
    s.m.have_chain = true;
    snprintf(s.m.chain.chain, sizeof(s.m.chain.chain), "main");
    if (s.m.bal) {
        s.m.bal->n = 2;
        snprintf(s.m.bal->rows[1].addr, sizeof(s.m.bal->rows[1].addr), "%s", SEND_Z1);
        s.m.bal->rows[1].kind = ZW_ADDR_SAPLING;
    }
    scene_render(&s, ZW_SCREEN_RECEIVE, 1100, 720, 1.0f);
    shown = gui_ui_get(s.ui, "receive.address");
    note = gui_ui_get(s.ui, "receive.note");
    want = s.m.bal ? s.m.bal->rows[1].addr : "";
    CHECK("receive screen shows the private address",
          s.m.bal && shown && zw_receive_address(&s.m) == want &&
          !strcmp(shown, want) && strcmp(shown, s.m.bal->rows[0].addr) != 0);
    CHECK("receive note tells the user the payment stays private",
          note && strstr(note, "does not reveal") != NULL);
    CHECK("Ctrl+C copies the focused address", receive_copied(&s, want));
    if (s.m.bal) test_receive_copy_button(&s, want);
    scene_free(&s);
}

/* Deterministic 43-byte public address payloads encoded by the project Bech32
 * codec. The second 5-bit symbol varies from 0 through 7. */
static const char *const roster_fixture[] = {
    "zs1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqpq6d8g",
    "zs1qpqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq4qkayw",
    "zs1qzqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqzypy",
    "zs1qrqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq5qw5zz",
    "zs1qyqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqrqrlts",
    "zs1q9qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqhq00gk",
    "zs1qxqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqzqmkdu",
    "zs1q8qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqkqhxw6",
};

static void load_roster(struct node *n, struct zw_model *m, size_t count)
{
    char json[1400];
    size_t used = 0;
    for (size_t i = 0; i < count; i++)
        used += (size_t)snprintf(json + used, sizeof(json) - used, "%s\"%s\"", i ? "," : "[", roster_fixture[i]);
    snprintf(json + used, sizeof(json) - used, ",\"%s\",\"" SEND_T1 "\","
             "\"zregtestsapling19s49yhtrvew3m448t42ygurg9kwqju46hx89t5acdydt5pjnggpfa2vhhw44tnytkdx72zg4t0h\"]",
             roster_fixture[0]);
    write_file(n->dir, "z_listaddresses.json", json);
    struct zw_result r = {.generation = m->generation};
    (void)zw_query_run(n->rpc, ZW_Q_RECEIVE, &r);
    (void)zw_model_apply(m, &r);
}

static bool roster_click(struct scene *s, const char *id)
{
    const struct gui_node *node = node_of(s, id);
    if (!node) return false;
    struct gui_event click = {.type = GUI_EV_MOUSE_BUTTON};
    click.button.x = node->frame.x + node->frame.w / 2;
    click.button.y = node->frame.y + node->frame.h / 2;
    click.button.button = click.button.clicks = 1;
    click.button.down = true;
    struct gui_action act = {0};
    (void)gui_ui_event(s->ui, &click, &act);
    click.button.down = false;
    if (!gui_ui_event(s->ui, &click, &act) || !zw_receive_inventory_action(&s->m, s->ui, &act)) return false;
    scene_render(s, ZW_SCREEN_RECEIVE, 640, 480, 1.0f);
    return true;
}

static void choose_later_address(struct scene *s, struct node *n)
{
    scene_render(s, ZW_SCREEN_RECEIVE, 640, 480, 1.0f);
    CHECK("Receive opens its private address inventory", roster_click(s, "r_choose"));
    CHECK("the next page is reachable at minimum width", roster_click(s, "r_next") && s->m.rcv.page == 1);
    char wanted[100];
    snprintf(wanted, sizeof(wanted), "%s", gui_ui_get(s->ui, "r_private_1"));
    CHECK("selecting an unfunded address on page two returns to sharing",
          roster_click(s, "r_private_1") && !s->m.rcv.choosing && !strcmp(s->m.rcv.selected, wanted));
    CHECK("the selected address matches the painted QR and exact clipboard bytes",
          receive_qr_matches(s, wanted) && receive_copied(s, wanted));
    zw_receive_forget(&s->m.rcv, true);
    CHECK("a refreshing selection cannot share cached fallback funds", !zw_receive_address(&s->m));
    load_roster(n, &s->m, 8);
    CHECK("refresh restores selection only after confirming ownership", zw_receive_address(&s->m) &&
          !strcmp(zw_receive_address(&s->m), wanted) && s->m.rcv.page == 1);
}

static void test_receive_inventory(void)
{
    struct node n;
    bool ready = node_start(&n, NULL, "private_roster");
    CHECK("private roster fixture starts", ready);
    if (!ready) { node_stop(&n); return; }
    struct scene s = {0};
    zw_model_init(&s.m, ZW_PROFILE_Z23);
    write_file(n.dir, "getblockchaininfo.json", "{\"chain\":\"main\",\"blocks\":1}");
    struct zw_result r = {0};
    (void)zw_query_run(n.rpc, ZW_Q_CHAIN, &r);
    (void)zw_model_apply(&s.m, &r);
    load_roster(&n, &s.m, 8);
    CHECK("the full roster excludes duplicates, public addresses and other networks", s.m.rcv.count == 8);
    choose_later_address(&s, &n);
    CHECK("owner can browse again without creating an address", roster_click(&s, "r_choose"));
    load_roster(&n, &s.m, 2);
    struct gui_action stale = {.name = "receive.select", .node_id = "r_private_1"};
    CHECK("a disappearing row cannot select its replacement", !zw_receive_inventory_action(&s.m, s.ui, &stale));
    CHECK("a smaller roster clamps the page and retires removed selection", s.m.rcv.page == 0 && !s.m.rcv.selected[0]);
    r = (struct zw_result){0};
    write_file(n.dir, "getblockchaininfo.json", "{\"chain\":\"ironwood-rel2\",\"blocks\":0}");
    (void)zw_query_run(n.rpc, ZW_Q_CHAIN, &r);
    (void)zw_model_apply(&s.m, &r);
    scene_render(&s, ZW_SCREEN_RECEIVE, 640, 480, 1.0f);
    CHECK("Ironwood handover retires inventory, sharing and selection", !s.m.rcv.count &&
          !node_of(&s, "r_choose") && !node_of(&s, "r_copy") && !node_of(&s, "r_qr"));
    CHECK("all roster actions used reads only", !zw_mock_calls(n.mock, "z_getnewaddress"));
    scene_free(&s);
    node_stop(&n);
}

static bool receive_card_ok(const struct scene *s)
{
    const struct gui_node *page = node_of(s, "r_page_wrap");
    const struct gui_node *card = node_of(s, "r_group");
    const struct gui_node *cap;
    if (!page || !card || card->first == GUI_NONE) return false;
    cap = &s->t->nodes[card->first];
    return page->style == GS_BACKUP_PAGE && page->pad == 16 && page->gap == 16 &&
           card->style == GS_BACKUP_CARD && card->pad == 16 && card->gap == 12 &&
           !strcmp(cap->id, "r_head") && style_is(s, "r_tab_private", GS_BUTTON_PRIMARY) &&
           style_is(s, "r_tab_transparent", GS_BACKUP_BTN) && node_of(s, "r_privacy");
}

static bool receive_share_ok(const struct scene *s, enum gui_style pill, const char *label)
{
    const struct gui_node *addr = node_of(s, "r_address");
    const struct gui_node *badge = node_of(s, "r_privacy");
    if (!addr || !badge) return false;
    return style_is(s, "r_copy", GS_BUTTON_PRIMARY) && style_is(s, "r_amount", GS_BACKUP_INPUT) &&
           style_is(s, "r_note", GS_BACKUP_MUTED) && addr->style == GS_BACKUP_BODY &&
           (addr->flags & (GUI_F_WRAP | GUI_F_SELECTABLE | GUI_F_FOCUSABLE)) ==
               (GUI_F_WRAP | GUI_F_SELECTABLE | GUI_F_FOCUSABLE) &&
           badge->style == pill && !strcmp(gui_tree_text(s->t, badge), label);
}

static bool receive_inventory_buttons(const struct scene *s)
{
    return style_is(s, "r_private_0", GS_BACKUP_BTN) && style_is(s, "r_private_1", GS_BACKUP_BTN) &&
           style_is(s, "r_back", GS_BACKUP_BTN) && !node_of(s, "r_copy");
}

static void test_receive_greenback(void)
{
    struct scene s = {0};
    zw_receive_addr *rows;
    zw_model_init(&s.m, ZW_PROFILE_Z23);
    s.m.conn = ZW_CONN_ONLINE;
    s.m.have_chain = true;
    snprintf(s.m.chain.chain, sizeof(s.m.chain.chain), "main");
    snprintf(s.m.rcv.fresh_z, sizeof(s.m.rcv.fresh_z), "%s", SEND_Z0);
    s.m.rcv.request_ready = true;
    scene_render(&s, ZW_SCREEN_RECEIVE, 1100, 720, 1.0f);
    CHECK("Receive is an elevated Greenback card", receive_card_ok(&s));
    CHECK("Receive copy is primary, amount is inset, and the private pill is shown",
          receive_share_ok(&s, GS_PILL_PRIVATE, "Private") && style_is(&s, "r_memo", GS_BACKUP_INPUT) &&
          style_is(&s, "r_copyreq", GS_BUTTON_PRIMARY));
    s.m.rcv.transparent = s.m.rcv.transparent_confirmed = true;
    snprintf(s.m.rcv.transparent_address, sizeof(s.m.rcv.transparent_address), "%s", SEND_T1);
    scene_render(&s, ZW_SCREEN_RECEIVE, 1100, 720, 1.0f);
    CHECK("a transparent receive address shows the public pill",
          receive_share_ok(&s, GS_PILL_PUBLIC, "PUBLIC") && !node_of(&s, "r_memo") &&
          style_is(&s, "r_tab_transparent", GS_BUTTON_PRIMARY) && style_is(&s, "r_tab_private", GS_BACKUP_BTN));
    rows = calloc(2, sizeof(*rows));
    CHECK("receive roster fixture allocates", rows != NULL);
    if (rows) {
        snprintf(rows[0], sizeof(rows[0]), "%s", roster_fixture[1]);
        snprintf(rows[1], sizeof(rows[1]), "%s", SEND_Z0);
        s.m.rcv.transparent = s.m.rcv.transparent_confirmed = false;
        s.m.rcv.roster = rows;
        s.m.rcv.count = 2;
        s.m.rcv.lookup_done = true;
        s.m.rcv.choosing = true;
        scene_render(&s, ZW_SCREEN_RECEIVE, 640, 480, 1.0f);
        CHECK("private inventory rows use Greenback buttons", receive_inventory_buttons(&s));
    }
    scene_free(&s);
}

static void test_ironwood_shielded_addrs(void)
{
    static const char iw_z[] =
        "ziron1atsuvqeuagmcdj89sflj82pgtqp3pl5n0fl2mxjz7cqrkx0ahlamk7x2709szvj6ggsncm7dn73";
    static const char iw_sap[] =
        "zironsapling1l8eg2eecn8nem2zns5t9k403arhjskg7kx0zy54ng64zx6sycwyanckv9w686zks5frgv2gfpcu";
    char iw_bad[sizeof(iw_z)];
    memcpy(iw_bad, iw_z, sizeof(iw_z));
    iw_bad[20] = iw_bad[20] == 'q' ? 'p' : 'q';
    CHECK("ziron1 Bech32m passes validation and tamper fails",
          zw_addr_kind_of(iw_z) == ZW_ADDR_SAPLING && zw_addr_check(iw_z) == ZW_AT_SAPLING &&
          zw_addr_is_z(iw_z) && zw_addr_check(iw_bad) == ZW_AT_INVALID &&
          zw_send_address_valid(iw_z, "ironwood-rel2") &&
          zw_receive_address_index(iw_z) == zw_receive_network_index("ironwood-rel2"));
    CHECK("legacy zironsapling1 validates for spend but is skipped for primary Receive",
          zw_addr_kind_of(iw_sap) == ZW_ADDR_SAPLING && zw_addr_check(iw_sap) == ZW_AT_SAPLING &&
          zw_send_address_valid(iw_sap, "ironwood-rel2") && zw_receive_address_index(iw_sap) < 0);
}

static void test_ironwood_sync_and_sender(void)
{
    struct zw_model m = {0};
    m.conn = ZW_CONN_ONLINE;
    m.profile = ZW_PROFILE_Z23;
    m.requested = ZW_PROFILE_RELEASE2;
    m.testnet = true;
    m.have_chain = m.have_wallet = m.have_net = true;
    snprintf(m.chain.chain, sizeof(m.chain.chain), "ironwood-rel2");
    m.chain.blocks = m.chain.headers = 1266;
    m.chain.tiptime = NOW_S - 30;
    m.net.connections = 2;
    m.wallet.known = m.wallet.send_allowed = true;
    m.wallet.current = false;
    m.wallet.scanned = -1;
    m.wallet.behind = 0;
    m.wallet.ironwood_ownership = ZW_OWNERSHIP_OBSERVED;
    CHECK("synced ironwood-rel2 with deferred Sapling scan is not reported as syncing",
          !zw_send_syncing(&m, NOW_S));
    m.wallet.behind = 1;
    CHECK("ironwood-rel2 still reports syncing when blocks_behind > 0", zw_send_syncing(&m, NOW_S));
    m.wallet.behind = 0;
    m.wallet.ironwood_ownership = ZW_OWNERSHIP_UNOBSERVED;
    CHECK("ironwood-rel2 still reports syncing without observed Ironwood ownership", zw_send_syncing(&m, NOW_S));
    m.wallet.ironwood_ownership = ZW_OWNERSHIP_OBSERVED;
    CHECK("ironwood-rel2 rejects legacy ztestsapling1 recipient address",
          !zw_send_address_valid("ztestsapling1pl3mn4u2gllcsr8rw0k5ahw9qjqynr5avjnknrkr532fd2seqkrzy53qg2k80a4p8xzkwqedwwn", "ironwood-rel2"));
}

static void test_ironwood_addr_kind(void)
{
    static const char iw_t[] = "N3tyusCY88JysF13Q9W7xAtEo9Sgk5hhQT3zfB";
    CHECK("Ironwood transparent address validates cleanly",
          zw_addr_check(iw_t) == ZW_AT_TRANSPARENT && zw_addr_is_t(iw_t) &&
          zw_receive_transparent_valid(iw_t, true) && !zw_receive_transparent_valid(iw_t, false) &&
          zw_send_address_valid(iw_t, "ironwood-rel2"));
    test_ironwood_shielded_addrs();
    test_ironwood_sync_and_sender();
    CHECK("zs, ztestsapling, zregtestsapling, zc, t1 kinds stay intact",
          zw_addr_kind_of("zs1abc") == ZW_ADDR_SAPLING &&
          zw_addr_kind_of("ztestsapling1abc") == ZW_ADDR_SAPLING &&
          zw_addr_kind_of("zcabc") == ZW_ADDR_SPROUT &&
          zw_addr_kind_of("t1abc") == ZW_ADDR_PUBLIC);
}

enum { W = 320, H = 180, GREEN = 0x5fd38d, DIM = 0x9aa59d };

static int green_y(const struct gui_surface *s, int32_t x)
{
    for (int32_t y = 0; y < s->h; y++)
        if (s->px[y * s->stride + x] == GREEN) return y;
    return -1;
}

static bool collecting(const struct gui_surface *s)
{
    bool text = false;
    for (int32_t y = 0; y < s->h; y++) {
        for (int32_t x = 0; x < s->w; x++) {
            uint32_t c = s->px[y * s->stride + x];
            if (c == GREEN) return false;
            if (c == DIM && y > H / 3 && y < H * 2 / 3) text = true;
        }
    }
    return text;
}

static bool render_chart(struct gui_ui *ui, struct gui_surface *s, struct zw_node_history *h)
{
    gui_ui_layout(ui, W, H);
    gui_ui_paint(ui, s, NULL, 0);
    bool empty = collecting(s);
    h->count = 1;
    gui_ui_paint(ui, s, NULL, 0);
    bool single = collecting(s);
    h->count = 2;
    gui_ui_paint(ui, s, NULL, 0);
    int flat = green_y(s, W / 4);
    bool horizontal = flat > H / 3 && flat < H * 2 / 3 && flat == green_y(s, W * 3 / 4);
    h->points[1].solps = 300;
    gui_ui_paint(ui, s, NULL, 0);
    int left = green_y(s, W / 4), right = green_y(s, W * 3 / 4);
    bool rising = right > 0 && left > right + H / 5;
    h->count = 3;
    h->points[1].age_seconds = 3600;
    h->points[2] = (struct zw_node_point){0, 100};
    gui_ui_paint(ui, s, NULL, 0);
    int peak = green_y(s, W * 9 / 10), middle = green_y(s, W / 2);
    bool age_position = peak > 0 && middle > peak + H / 8;
    printf("  Node chart collecting, single, flat, rising and time-spaced peak: %d %d %d %d %d\n",
           empty, single, horizontal, rising, age_position);
    return empty && single && horizontal && rising && age_position;
}

static bool chart_bounds(struct gui_ui *ui, struct gui_surface *s, struct zw_node_history *h)
{
    h->count = 2;
    h->points[0] = (struct zw_node_point){84000, 0};
    h->points[1] = (struct zw_node_point){0, 0};
    gui_ui_paint(ui, s, NULL, 0);
    int zero = green_y(s, W / 2);
    bool centered = zero > H / 3 && zero < H * 2 / 3;
    h->points[0].solps = DBL_MAX;
    gui_ui_paint(ui, s, NULL, 0);
    bool falling = green_y(s, W / 4) < green_y(s, W * 3 / 4);
    h->points[1].solps = (double)NAN;
    gui_ui_paint(ui, s, NULL, 0);
    return centered && falling && collecting(s);
}

static bool node_chart_pixels(void)
{
    struct gui_tree *tree = gui_tree_new();
    struct gui_ui *ui = tree ? gui_ui_new(tree) : NULL;
    uint32_t *pixels = calloc(W * H, sizeof(*pixels));
    bool ok = false;
    if (ui && pixels) {
        struct zw_node_history h = {.points = {{86400,100},{0,100}}};
        struct gui_surface s = {.px = pixels, .w = W, .h = H, .stride = W, .clip = {0,0,W,H}};
        gui_tree_begin(tree);
        gui_box(tree, "root", GUI_COL, GS_SCREEN);
        zw_node_chart_build(tree, &h);
        gui_end(tree);
        if (gui_tree_end(tree, NULL, 0)) {
            gui_ui_rebind(ui);
            ok = render_chart(ui, &s, &h) && chart_bounds(ui, &s, &h);
        }
    }
    free(pixels);
    gui_ui_free(ui);
    gui_tree_free(tree);
    return ok;
}

static void complete_node_history(struct zw_worker *w, struct zw_model *m)
{
    struct zw_result reply = {0};
    uint64_t start = real_ms();
    while (real_ms() - start < 5000 && !m->node_scan.completed) {
        if (zw_worker_drain(w, &reply, 1)) (void)zw_node_apply(w, m, &reply, true);
        else platform_sleep_ms(1); /* real-clock: wait for the loopback fixture */
    }
}

static void check_chart_interaction(const struct zw_model *m)
{
    struct scene s = {.m = *m};
    scene_render(&s, ZW_SCREEN_ADVANCED, 1100, 720, 1.0f);
    struct app a = {.model = *m, .screen = ZW_SCREEN_ADVANCED, .ui = s.ui};
    CHECK("the observed chart includes a keyboard-accessible sample control",
          node_of(&s, "node_chart") && node_of(&s, "node_chart_sample"));
    if (s.ui) {
        chart_action(&a, "node.chart.sample");
        zw_advanced_publish(&a.model, a.ui);
        CHECK("selecting the newest observation displays its measured rate",
              a.model.node_history.selected == 2 && strstr(gui_ui_get(s.ui, "adv.sample"), "926 Sol/s"));
        chart_action(&a, "node.chart.sample");
        zw_advanced_publish(&a.model, a.ui);
        CHECK("cycling selects the older zero reading",
              a.model.node_history.selected == 1 && strstr(gui_ui_get(s.ui, "adv.sample"), "0 Sol/s"));
    }
    /* This scene borrows the model's heap-backed wallet data. */
    s.m = (struct zw_model){0};
    scene_free(&s);
}

static void check_sparse_history(struct zw_worker *w, struct zw_model *m)
{
    const struct zw_node_history *h = &m->node_history;
    uint64_t plotted = zw_structure_key(m, ZW_SCREEN_ADVANCED);
    m->chain.blocks = 64;
    zw_node_poll(w, m);
    complete_node_history(w, m);
    struct scene single = {.m.conn=m->conn, .m.node_scan=m->node_scan, .m.node_history=*h};
    scene_render(&single, ZW_SCREEN_ADVANCED, 1100, 720, 1.0f);
    const struct gui_node *status = node_of(&single, "node_chart_status");
    CHECK("a completed one-point history replaces the graph with a final status",
          m->node_scan.completed && h->count == 1 && status && !node_of(&single, "node_chart") &&
          plotted != zw_structure_key(m, ZW_SCREEN_ADVANCED));
    scene_free(&single);
    m->chain.blocks = 32;
    zw_node_poll(w, m);
    CHECK("rewind below the sampling window clears the graph without another RPC",
          m->node_scan.completed && !h->count && !zw_worker_busy(w) &&
          plotted != zw_structure_key(m, ZW_SCREEN_ADVANCED));
}

static void test_node_chart_reads(void)
{
    struct node n;
    if (!legacy_start(&n, "node_history", "chartwin", "rpcuser=chartfixture\nrpcpassword=chartfixturepass\n",
                      "chartfixture:chartfixturepass")) {
        CHECK("Node chart fixture starts", false);
        node_stop(&n);
        return;
    }
    struct zw_model m;
    zw_model_init(&m, ZW_PROFILE_ZCLASSICD);
    struct zw_result r = {0};
    (void)zw_query_run(n.rpc, ZW_Q_CHAIN, &r);
    (void)zw_model_apply(&m, &r);
    struct zw_worker *w = zw_worker_start(NULL, &n.opt);
    CHECK("Node chart worker starts with no history reads", w && !zw_mock_calls(n.mock, "getnetworksolps"));
    if (w) {
        zw_node_poll(w, &m);
        complete_node_history(w, &m);
        const struct zw_node_history *h = &m.node_history;
        CHECK("the chart samples three windows above the genesis boundary",
              m.node_scan.completed && zw_mock_calls(n.mock, "getnetworksolps") == 3 &&
              zw_mock_saw(n.mock, "[32,128]") && zw_mock_saw(n.mock, "[32,96]") && zw_mock_saw(n.mock, "[32,64]"));
        CHECK("chart history retains observed zero and fractional samples in time order",
              h->count == 2 && h->points[0].age_seconds == 4800 && h->points[0].solps == 0 &&
              h->points[1].age_seconds == 0 && h->points[1].solps == 926.125);
        check_chart_interaction(&m);
        check_sparse_history(w, &m);
        m.node_history.count = 1;
        struct zw_result lost = {.kind = ZW_Q_CHAIN, .generation = m.generation, .err = ZW_ERR_AUTH};
        (void)zw_model_apply(&m, &lost);
        CHECK("a hard RPC disconnect retires samples before the next poll",
              !m.node_history.count && !m.node_scan.started && m.conn == ZW_CONN_AUTH);
        m.node_scan.started = true;
        zw_model_watchdog(&m, m.port);
        CHECK("disconnection clears the old graph", !m.node_history.count && !m.node_scan.started);
        zw_worker_stop(w);
    }
    zw_model_free(&m);
    node_stop(&n);
}

static void drain_block_fixture(struct zw_worker *w, struct zw_model *m)
{
    uint64_t start = real_ms();
    struct zw_result r = {0};
    while (real_ms() - start < 5000) {
        if (zw_worker_drain(w, &r, 1)) {
            (void)zw_node_blocks_apply(w, m, &r, true);
            if (!m->node_blocks.waiting) break;
        } else platform_sleep_ms(1); /* real-clock: waiting for the loopback worker */
    }
}

static void check_lookup_copy(const struct zw_model *m);

static void check_block_lookups(struct zw_worker *w, struct zw_model *m, struct zw_mock *mock)
{
    struct zw_node_blocks *b = &m->node_blocks;
    zw_node_lookup(w, m, " 0003 ");
    drain_block_fixture(w, m);
    CHECK("padded height resolves to exact requested block", b->have_lookup && b->found.height == 3);
    check_lookup_copy(m);
    zw_node_lookup(w, m, b->rows[1].hash);
    drain_block_fixture(w, m);
    CHECK("full hash returns matching observed metadata", b->have_lookup && b->found.height == 6 &&
          b->found.txs == 1 && b->found.bytes == 15360 && b->found.difficulty == 34.25);
    zw_node_lookup(w, m, "bad-selector");
    CHECK("invalid selector clears previous match without contacting node",
          b->show_lookup && !b->have_lookup && zw_mock_calls(mock, "getblock") == 9);
    zw_node_lookup(w, m, "90");
    drain_block_fixture(w, m);
    CHECK("missing height reports no match", b->show_lookup && !b->have_lookup && zw_mock_calls(mock, "getblock") == 10);
}

static void check_block_reorg(struct zw_worker *w, struct zw_model *m)
{
    struct zw_node_blocks *b = &m->node_blocks;
    struct zw_result old = {.kind=ZW_Q_NODE_LOOKUP, .err=ZW_OK, .profile=m->profile,
        .generation=m->generation, .port=m->port, .block_ticket=b->lookup_ticket, .block=b->rows[0]};
    snprintf(old.datadir, sizeof(old.datadir), "%s", m->datadir);
    b->found = old.block;
    b->height_lookup = b->show_lookup = b->have_lookup = true;
    b->tip++;
    b->waiting = true;
    b->attempted = UINT8_MAX;
    struct zw_result replacement = old;
    replacement.kind = ZW_Q_NODE_BLOCK;
    replacement.block_ticket = b->batch;
    replacement.block.height = b->tip;
    memset(replacement.block.previous, 'a', 64);
    CHECK("a new tip on a different parent retires the old numeric lookup",
          zw_node_blocks_apply(w, m, &replacement, true) && !b->have_lookup && !b->show_lookup && b->count == 1);
    CHECK("a displaced lookup reply is discarded", !zw_node_blocks_apply(w, m, &old, true));
    old.block_ticket = b->lookup_ticket;
    b->height_lookup = b->have_lookup = b->show_lookup = true;
    m->chain.blocks = b->tip;
    m->chain.have_tip_hash = b->have_tip_hash = true;
    memset(m->chain.tip_hash, 0x42, sizeof(m->chain.tip_hash));
    zw_node_blocks_poll(w, m);
    CHECK("same-height replacement clears stale rows and numeric results",
          !b->count && !b->show_lookup && !b->have_lookup && !zw_node_blocks_apply(w, m, &old, true));
}

static void check_lookup_copy(const struct zw_model *m)
{
    struct scene s = {.m = *m};
    s.m.node_blocks_open = true;
    scene_render(&s, ZW_SCREEN_ADVANCED, 1100, 720, 1.0f);
    CHECK("lookup shows a dedicated copy control", node_of(&s, "block.copy_lookup"));
    if (s.ui) {
        const char *hash = zw_node_block_copy(&s.m, s.ui, "block.copy_lookup");
        CHECK("lookup copy uses the full displayed hash", hash && !strcmp(hash, m->node_blocks.found.hash));
        s.m.node_blocks.check_parent = true;
        CHECK("a height result cannot be copied before extension verification",
              !zw_node_block_copy(&s.m, s.ui, "block.copy_lookup"));
    }
    s.m = (struct zw_model){0};
    scene_free(&s);
}

static void check_block_copy_identity(struct zw_model *m)
{
    struct app a = {.model=*m, .screen=ZW_SCREEN_ADVANCED};
    a.model.node_blocks_open = true;
    a.tree = gui_tree_new();
    a.ui = a.tree ? gui_ui_new(a.tree) : NULL;
    CHECK("block copy fixture initializes", a.ui);
    if (a.ui && rebuild(&a)) {
        gui_ui_layout(a.ui, 1100, 720);
        (void)zw_node_blocks_fit(&a.model, a.ui);
        int at = gui_tree_find(a.tree, "block.copy0");
        CHECK("first observed block has a copy button", at >= 0);
        if (at >= 0) {
            struct gui_rect r = a.tree->nodes[at].frame;
            struct gui_event ev = {.type=GUI_EV_MOUSE_BUTTON};
            ev.button.x = r.x + r.w / 2;
            ev.button.y = r.y + r.h / 2;
            ev.button.button = 1;
            ev.button.down = true;
            struct gui_action act = {0};
            (void)gui_ui_event(a.ui, &ev, &act);
            CHECK("press binds the current displayed hash", !strcmp(a.ui->pressed, "block.copy0") &&
                  zw_node_block_copy(&a.model, a.ui, "block.copy0"));
            a.model.node_blocks.rows[0] = a.model.node_blocks.rows[1];
            a.have_key = false;
            CHECK("rebinding a displaced row cancels the active press", rebuild(&a) && !a.ui->pressed[0]);
            gui_ui_layout(a.ui, 1100, 720);
            ev.button.down = false;
            (void)gui_ui_event(a.ui, &ev, &act);
            CHECK("releasing the displaced row issues no copy action", !act.name[0]);
        }
    }
    gui_ui_free(a.ui);
    gui_tree_free(a.tree);
}

static void test_node_block_reads(void)
{
    struct node n;
    if (!legacy_start(&n, "node_blocks", "blocklookup", "rpcuser=fixture\nrpcpassword=fixture\n", "fixture:fixture")) {
        CHECK("block lookup fixture starts", false);
        return;
    }
    struct zw_model m;
    zw_model_init(&m, ZW_PROFILE_ZCLASSICD);
    m.conn = ZW_CONN_ONLINE;
    m.have_chain = true;
    m.chain.blocks = 6;
    m.port = n.port;
    snprintf(m.datadir, sizeof(m.datadir), "%s", n.dir);
    struct zw_worker *w = zw_worker_start(NULL, &n.opt);
    CHECK("block worker starts", w);
    if (w) {
        zw_node_blocks_poll(w, &m);
        drain_block_fixture(w, &m);
        CHECK("latest six heights are ordered", m.node_blocks.count == 6 && m.node_blocks.rows[0].height == 6 &&
              m.node_blocks.rows[5].height == 1 && zw_mock_calls(n.mock, "getblock") == 6);
        m.chain.blocks = 7;
        zw_node_blocks_poll(w, &m);
        drain_block_fixture(w, &m);
        CHECK("new tip retains overlap and expires oldest", m.node_blocks.count == 6 &&
              m.node_blocks.rows[0].height == 7 && m.node_blocks.rows[5].height == 2 && zw_mock_calls(n.mock, "getblock") == 7);
        check_block_lookups(w, &m, n.mock);
        check_block_copy_identity(&m);
        check_block_reorg(w, &m);
        zw_worker_stop(w);
    }
    zw_model_free(&m);
    node_stop(&n);
}

static bool token_cell_is(struct gui_ui *ui, const char *table, size_t row, size_t col, const char *want)
{
    const struct gui_table_source *source = gui_ui_source(ui, table);
    char text[160];
    enum gui_style style;
    return source && source->cell(source->ctx, row, col, text, sizeof(text), &style) && !strcmp(text, want);
}

#define TOKEN_ID "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
#define TOKEN_TX "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"

static void native_token_fixture(struct node *n, const char *units)
{
    char reply[720];
    snprintf(reply, sizeof(reply),
             "{\"schema\":\"zcl.zslp_wallet_inventory.v1\",\"wallet_scope\":\"test\","
             "\"wallet_instance_id\":\"22222222222222222222222222222222\","
             "\"network_genesis\":\"" TOKEN_ID "\",\"money_snapshot_root\":\"" TOKEN_TX "\","
             "\"tip_height\":119,\"tokens\":[{\"token_id\":\"" TOKEN_ID "\","
             "\"ticker\":\"AUD\",\"name\":\"Audit\",\"available_units\":\"%s\",\"decimals\":2}]}",
             units);
    write_file(n->dir, "zslp_wallet_inventory.json", reply);
}

static bool token_fetch(struct node *n, struct zw_model *m, enum zw_err expected)
{
    struct zw_result r = {.generation = m->generation};
    enum zw_err err = zw_query_run(n->rpc, ZW_Q_TOKENS, &r);
    zw_model_apply(m, &r);
    return err == expected;
}

static void check_native_token_handover(struct node *n, struct scene *s)
{
    struct zw_result late = {.generation = s->m.generation};
    CHECK("native inventory is in flight before handover",
          zw_query_run(n->rpc, ZW_Q_TOKENS, &late) == ZW_OK && late.tokens);
    zw_model_watchdog(&s->m, n->port);
    CHECK("handover releases inventory and rejects its late reply",
          !s->m.tokens && !zw_model_apply(&s->m, &late) && !late.tokens);
    names_fetch(n, s, ZW_Q_CHAIN);
    names_fetch(n, s, ZW_Q_WALLET);
    CHECK("a reconnected node must advertise Tokens again",
          s->m.conn == ZW_CONN_ONLINE && !zw_tokens_available(&s->m));
    remove_file(n->dir, "zslp_wallet_inventory.json");
    CHECK("a native node with the RPC withdrawn keeps Tokens hidden",
          token_fetch(n, &s->m, ZW_ERR_RPC) && !zw_tokens_available(&s->m));
}

static void check_ironwood_token_read(struct node *n)
{
    n->opt.profile = ZW_PROFILE_RELEASE2;
    native_token_fixture(n, "1");
    struct zw_result r = {0};
    size_t calls = zw_mock_calls(n->mock, "zslp_wallet_inventory");
    CHECK("Ironwood refuses a token read on the wrong chain before inventory leaves the node",
          zw_query_run(n->rpc, ZW_Q_TOKENS, &r) == ZW_ERR_BAD_REPLY &&
          zw_mock_calls(n->mock, "zslp_wallet_inventory") == calls);
    zw_result_release(&r);
    write_file(n->dir, "getblockchaininfo.json", "{\"chain\":\"ironwood-rel2\",\"blocks\":119}");
    write_file(n->dir, "getblockhash.json", "\"0eadaa0b42b377b8d05d1a9b313f1795b8ac4553217a5d06b0f66cddff8c78e7\"");
    CHECK("Ironwood permits inventory after verifying its chain and genesis",
          zw_query_run(n->rpc, ZW_Q_TOKENS, &r) == ZW_OK && r.tokens &&
          zw_mock_calls(n->mock, "zslp_wallet_inventory") == calls + 1);
    zw_result_release(&r);
}

static void test_native_tokens(void)
{
    struct node n;
    if (!node_start(&n, NULL, "native_tokens")) {
        CHECK("native token fixture starts", false);
        node_stop(&n);
        return;
    }
    struct scene s = {0};
    struct gui_table_source source;
    zw_model_init(&s.m, ZW_PROFILE_AUTO);
    write_file(n.dir, "getblockchaininfo.json", "{\"chain\":\"main\",\"blocks\":119}");
    write_file(n.dir, "walletsummary.json", "{\"schema\":\"zcl.wallet_summary.v1\",\"spendable_zat\":0}");
    names_fetch(&n, &s, ZW_Q_CHAIN);
    names_fetch(&n, &s, ZW_Q_WALLET);
    native_token_fixture(&n, "9007199254740993");
    CHECK("a valid native inventory advertises Tokens", token_fetch(&n, &s.m, ZW_OK) &&
          zw_tokens_available(&s.m) && zw_mock_saw(n.mock, "\"zslp_wallet_inventory\",\"params\":[]"));
    scene_render(&s, ZW_SCREEN_TOKENS, 1100, 720, 1.0f);
    zw_tokens_source(s.ui, &source, &s.m);
    CHECK("native token balances preserve integer precision",
          node_of(&s, "tokens_table") && !node_of(&s, "tokens_outputs") &&
          token_cell_is(s.ui, "wallet.tokens", 0, 2, "90071992547409.93"));
    native_token_fixture(&n, "9223372036854775808");
    CHECK("overflowing native inventory is rejected without caching rows",
          token_fetch(&n, &s.m, ZW_ERR_BAD_REPLY) && !s.m.tokens && s.m.conn == ZW_CONN_ONLINE);
    native_token_fixture(&n, "1");
    CHECK("a subsequent valid inventory restores Tokens",
          token_fetch(&n, &s.m, ZW_OK) && zw_tokens_available(&s.m) && s.m.tokens);
    check_native_token_handover(&n, &s);
    check_ironwood_token_read(&n);
    scene_free(&s);
    node_stop(&n);
}

static void write_beta15_token_fixture(struct node *n)
{
    write_file(n->dir, "getblockchaininfo.json", "{\"chain\":\"main\",\"blocks\":119}");
    write_file(n->dir, "getnetworkinfo.json", "{\"connections\":1}");
    write_file(n->dir, "getinfo.json", "{\"version\":2010215}");
    write_file(n->dir, "getwalletsummary.json", "{\"private\":0,\"transparent\":0}");
    write_file(n->dir, "listunspent.json", "[]");
    write_file(n->dir, "z_listunspent.json", "[]");
    write_file(n->dir, "znam_getindexinfo.json", "{\"enabled\":true,\"synced\":true}");
    write_file(n->dir, "znam_listmine.json", "[{\"name\":\"fixture\",\"value\":\"target\","
                                        "\"type\":\"t-address\",\"registeredheight\":100}]");
    write_file(n->dir, "zslp_getindexinfo.json", "{\"enabled\":\"true\"}");
    write_file(n->dir, "zslp_listunspent.json",
        "{\"synced\":false,\"balances\":[{\"tokenid\":\"" TOKEN_ID "\","
        "\"ticker\":\"AUD\",\"decimals\":2,\"amount\":\"184467440737095516.15\"}],"
        "\"outputs\":[{\"tokenid\":\"" TOKEN_ID "\",\"ticker\":\"AUD\",\"decimals\":2,\"amount\":\"0.00\","
        "\"txid\":\"" TOKEN_TX "\",\"vout\":3,\"address\":\"" SEND_T1 "\",\"role\":\"mintbaton\","
        "\"confirmations\":8,\"protected\":true}]}");
}

static void check_beta15_token_tables(struct app *a)
{
    int notice = gui_tree_find(a->tree, "tokens_notice");
    CHECK("Beta15 displays exact balances and the syncing index notice",
          token_cell_is(a->ui, "wallet.tokens", 0, 2, "184467440737095516.15") &&
          notice >= 0 && strstr(gui_tree_text(a->tree, &a->tree->nodes[notice]), "still building") &&
          gui_tree_find(a->tree, "tokens_outputs") >= 0);
    CHECK("wide inventory displays mint batons and protection",
          token_cell_is(a->ui, "wallet.token_outputs", 0, 1, "Mint baton") &&
          token_cell_is(a->ui, "wallet.token_outputs", 0, 6, "Yes"));
    gui_headless_set_size(a->win, 900, 600, 1.0f);
    render(a);
    CHECK("narrow inventory keeps the output details visible",
          token_cell_is(a->ui, "wallet.token_outputs", 1, 1, "Mint baton") &&
          token_cell_is(a->ui, "wallet.token_outputs", 6, 0, "Protected") &&
          token_cell_is(a->ui, "wallet.token_outputs", 6, 1, "Yes"));
}

static void check_token_copy(struct app *a)
{
    gui_ui_focus(a->ui, "tokens_table");
    gui_clipboard_set_text(a->win, "prior", 5);
    press_shortcut(a, GUI_KEY_C, GUI_MOD_CTRL);
    CHECK("Ctrl+C leaves the clipboard alone without a selected token", clipboard_is(a, "prior"));
    press_shortcut(a, GUI_KEY_HOME, 0);
    press_shortcut(a, GUI_KEY_C, GUI_MOD_CTRL);
    CHECK("Ctrl+C copies the full selected token ID and confirms it",
          clipboard_is(a, TOKEN_ID) && !strcmp(a->model.msg, "Token ID copied to clipboard"));
    gui_clipboard_set_text(a->win, "prior", 5);
    CHECK("double-click copies the full token ID and confirms it",
          double_click_first_row(a, "tokens_table") && clipboard_is(a, TOKEN_ID) &&
          !strcmp(a->model.msg, "Token ID copied to clipboard"));
}

static void check_name_copy(struct app *a, struct node *n)
{
    write_owned_name(n, SEND_T1, "100");
    enqueue(a, ZW_Q_NAMES);
    settle(a);
    gui_ui_focus(a->ui, "names_table");
    press_shortcut(a, GUI_KEY_HOME, 0);
    press_shortcut(a, GUI_KEY_C, GUI_MOD_CTRL);
    CHECK("Ctrl+C copies the full selected name target and confirms it",
          clipboard_is(a, SEND_T1) && !strcmp(a->model.msg, "Address copied to clipboard"));
    gui_clipboard_set_text(a->win, "prior", 5);
    CHECK("double-click copies the full name target and confirms it",
          double_click_first_row(a, "names_table") && clipboard_is(a, SEND_T1) &&
          !strcmp(a->model.msg, "Address copied to clipboard"));

    write_owned_name(n, "", "100");
    enqueue(a, ZW_Q_NAMES);
    settle(a);
    gui_ui_focus(a->ui, "names_table");
    press_shortcut(a, GUI_KEY_HOME, 0);
    press_shortcut(a, GUI_KEY_C, GUI_MOD_CTRL);
    CHECK("Ctrl+C copies the name when its target is empty",
          clipboard_is(a, "z23-parity") && !strcmp(a->model.msg, "Name copied to clipboard"));
}

static void check_beta15_token_navigation(struct app *a, struct node *n)
{
    CHECK("unsupported Tokens stays hidden beside Names",
          gui_tree_find(a->tree, "nav_names") >= 0 && gui_tree_find(a->tree, "nav_tokens") < 0);
    write_file(n->dir, "zslp_getindexinfo.json", "{\"enabled\":true}");
    enqueue(a, ZW_Q_WALLET);
    settle(a);
    CHECK("advertising the index adds Tokens and leaves inventory unread until opened",
          gui_tree_find(a->tree, "nav_tokens") >= 0 && !zw_mock_calls(n->mock, "zslp_listunspent"));
    CHECK("Tokens opens from the conditional rail", chooser_click(a, "nav_tokens") && a->screen == ZW_SCREEN_TOKENS);
    settle(a);
    CHECK("Beta15 inventory requests confirmed outputs", zw_mock_saw(n->mock, "\"zslp_listunspent\",\"params\":[1]"));
    check_token_copy(a);
    check_beta15_token_tables(a);
    write_file(n->dir, "zslp_getindexinfo.json", "{\"enabled\":false}");
    page_poll(a);
    settle(a);
    CHECK("withdrawing Tokens returns to Home and clears its inventory",
          a->screen == ZW_SCREEN_HOME && gui_tree_find(a->tree, "nav_tokens") < 0 && !a->model.tokens);
    CHECK("Names remains selectable after Tokens withdraws", chooser_click(a, "nav_names"));
    settle(a);
    CHECK("Names retains its table source after visiting Tokens",
          token_cell_is(a->ui, "names.owned", 0, 0, "@fixture"));
    check_name_copy(a, n);
}

static void test_beta15_tokens(void)
{
    struct node n;
    struct app a = {0};
    if (legacy_start(&n, NULL, "beta15_tokens", "rpcuser=u\nrpcpassword=p\n", "u:p")) {
        write_beta15_token_fixture(&n);
        n.opt.width = 1100;
        n.opt.height = 720;
        n.opt.backend = GUI_BACKEND_HEADLESS;
        n.opt.qa_frames = 1;
        const struct connection_options connections = {.launch = &n.opt};
        a.connections = &connections;
        a.o = &n.opt;
        char err[64];
        bool ready = open_window(&a, err, sizeof(err)) && prepare_session(&a);
        CHECK("Beta15 token fixture starts", ready);
        if (ready) {
            start_session(&a, NULL);
            settle(&a);
            check_beta15_token_navigation(&a, &n);
        }
    } else CHECK("Beta15 token fixture starts", false);
    app_case_down(&a, &n);
}

#undef TOKEN_TX
#undef TOKEN_ID

#define PHRASE_FOUR "abandon abandon abandon abandon "
#define PHRASE_FIXTURE PHRASE_FOUR PHRASE_FOUR PHRASE_FOUR PHRASE_FOUR PHRASE_FOUR "abandon abandon abandon art"
#define PHRASE_SHORT_ID "0a1b2c3d4e5f6789"
#define PHRASE_ID PHRASE_SHORT_ID "0102030405060708090a0b0c0d0e0ffedcba987654321012"

static const char *zw_backup_test_text(struct app *a, const char *id)
{
    int at = gui_tree_find(a->tree, id);
    return at < 0 ? "" : gui_tree_text(a->tree, &a->tree->nodes[at]);
}

static bool zw_backup_test_open(struct app *a)
{
    bool opened = chooser_click(a, "nav_more") && chooser_click(a, "mf_phrase");
    settle(a);
    return opened && a->screen == ZW_SCREEN_BACKUP;
}

static bool zw_backup_test_show(struct app *a)
{
    bool clicked = chooser_click(a, "phrase_show");
    settle(a);
    return clicked && a->phrase.words[0][0] && gui_tree_find(a->tree, "backup_grid") >= 0;
}

static bool zw_backup_test_hidden(struct app *a)
{
    return gui_tree_find(a->tree, "backup_grid") < 0 &&
           gui_tree_find(a->tree, "phrase_show") >= 0;
}

static bool zw_backup_test_zero(const void *data, size_t len)
{
    const unsigned char *p = data;
    for (size_t i = 0; i < len; i++)
        if (p[i]) return false;
    return true;
}

static bool zw_backup_test_input_zero(struct app *a, const char *id)
{
    const struct gui_input_state *in = gui_ui_input_find(a->ui, id, false, 0);
    return !in || zw_backup_test_zero(in->buf, in->cap + 1);
}

static bool zw_backup_test_empty(struct app *a)
{
    return zw_backup_test_zero(a->phrase.words, sizeof(a->phrase.words)) &&
           zw_backup_test_input_zero(a, ZW_PHRASE_INPUT) &&
           zw_backup_test_input_zero(a, zw_backup_quiz_ids[0]) &&
           zw_backup_test_input_zero(a, zw_backup_quiz_ids[1]) &&
           zw_backup_test_input_zero(a, zw_backup_quiz_ids[2]);
}

static bool zw_backup_page_ok(const struct gui_tree *t)
{
    int at = gui_tree_find(t, "backup_page");
    const struct gui_node *n;
    if (at < 0) return false;
    n = &t->nodes[at];
    return n->style == GS_BACKUP_PAGE && n->pad == 16 && n->gap == 16;
}

static bool zw_backup_card_ok(const struct gui_tree *t, const char *id, const char *title)
{
    int at = gui_tree_find(t, id);
    const struct gui_node *card, *cap;
    if (at < 0) return false;
    card = &t->nodes[at];
    if (card->first == GUI_NONE) return false;
    cap = &t->nodes[card->first];
    return card->style == GS_BACKUP_CARD && card->pad == 16 && card->gap == 10 &&
           cap->style == GS_BACKUP_CAPTION && !strcmp(gui_tree_text(t, cap), title);
}

static bool zw_backup_word_ok(const struct gui_tree *t, const struct gui_node *n)
{
    return n->style == GS_BACKUP_WORD && (n->flags & GUI_F_SECRET) &&
           n->parent != GUI_NONE && t->nodes[n->parent].style == GS_BACKUP_WORD;
}

static bool zw_backup_file_btn(const struct gui_tree *t)
{
    int at = gui_tree_find(t, "backup_wallet_file");
    return at >= 0 && t->nodes[at].style == GS_BACKUP_BTN;
}

static bool zw_backup_quiz_input(const struct app *a)
{
    int at = gui_tree_find(a->tree, "backup_check1");
    const struct gui_node *n;
    if (at < 0) return false;
    n = &a->tree->nodes[at];
    return n->style == GS_BACKUP_INPUT && n->w == 140 && n->ikind == GUI_IN_SECRET;
}

static bool zw_backup_hint_is(const struct app *a, enum gui_style st)
{
    int at = gui_tree_find(a->tree, "backup_word_count");
    return at >= 0 && a->tree->nodes[at].style == st;
}

static bool zw_backup_error_warn(const struct app *a)
{
    int at = gui_tree_find(a->tree, "backup_check_error");
    return at >= 0 && a->tree->nodes[at].style == GS_BACKUP_WARN;
}

static bool zw_backup_verified_ok(const struct app *a)
{
    int at = gui_tree_find(a->tree, "backup_verified");
    return at >= 0 && a->tree->nodes[at].style == GS_BACKUP_OK;
}

static bool zw_backup_move_row(const struct app *a)
{
    int at = gui_tree_find(a->tree, "phrase.move.0");
    const struct gui_node *btn, *row;
    uint16_t i;
    if (at < 0) return false;
    btn = &a->tree->nodes[at];
    if (btn->style != GS_BACKUP_BTN || btn->parent == GUI_NONE) return false;
    row = &a->tree->nodes[btn->parent];
    if (row->style != GS_BACKUP_ROW) return false;
    for (i = row->first; i != GUI_NONE; i = a->tree->nodes[i].next)
        if (a->tree->nodes[i].style == GS_PILL_PUBLIC &&
            !strcmp(gui_tree_text(a->tree, &a->tree->nodes[i]), "PUBLIC"))
            return true;
    return false;
}

static void zw_backup_test_grid(struct app *a)
{
    bool ordered = true, private = true;
    struct gui_rect first = {0}, previous = {0};
    for (unsigned i = 1; i <= ZW_BACKUP_WORDS; i++) {
        char id[20], expected[24];
        snprintf(id, sizeof(id), "backup_word%u", i);
        snprintf(expected, sizeof(expected), "%2u  %s", i, i == ZW_BACKUP_WORDS ? "art" : "abandon");
        int at = gui_tree_find(a->tree, id);
        if (at < 0) { ordered = false; break; }
        const struct gui_node *n = &a->tree->nodes[at];
        if (i == 1) first = n->frame;
        else if (i % 6 == 1) ordered &= n->frame.y == first.y && n->frame.x > previous.x;
        else ordered &= n->frame.x == previous.x && n->frame.y > previous.y;
        ordered &= !strcmp(expected, gui_tree_text(a->tree, n));
        ordered &= zw_backup_word_ok(a->tree, n);
        private &= !(n->flags & (GUI_F_FOCUSABLE | GUI_F_SELECTABLE));
        previous = n->frame;
    }
    CHECK("all 24 numbered words lay out down each column of a 4 by 6 grid", ordered);
    gui_clipboard_set_text(a->win, "prior", 5);
    gui_ui_focus(a->ui, "backup_word1");
    press_shortcut(a, GUI_KEY_C, GUI_MOD_CTRL);
    CHECK("the numbered phrase cells cannot be copied", private && clipboard_is(a, "prior"));
}

static void zw_backup_test_layout(struct app *a)
{
    gui_headless_set_size(a->win, 1925, 1260, 1.75f);
    settle(a);
    int status = gui_tree_find(a->tree, "phrase_status");
    int card = gui_tree_find(a->tree, "backup_phrase");
    int restore = gui_tree_find(a->tree, "backup_restore");
    int files = gui_tree_find(a->tree, "backup_file");
    CHECK("at 175% DPI Backup matches beta15 plain status, hidden grid, and visible cards",
          status >= 0 && card >= 0 && restore >= 0 && files >= 0 &&
          a->tree->nodes[status].style == GS_BACKUP_WARN &&
          strstr(zw_backup_test_text(a, "phrase_status"), "Not written down yet") &&
          strstr(zw_backup_test_text(a, "phrase_status"), "1 older address with money") &&
          zw_backup_test_hidden(a));
    CHECK("Backup is a Greenback page of rounded cards",
          zw_backup_page_ok(a->tree) &&
          zw_backup_card_ok(a->tree, "backup_phrase", "Recovery phrase") &&
          zw_backup_card_ok(a->tree, "backup_funded", "Not in your phrase") &&
          zw_backup_card_ok(a->tree, "backup_restore", "Restore from a phrase") &&
          zw_backup_card_ok(a->tree, "backup_file", "Wallet file and keys") &&
          zw_backup_file_btn(a->tree));
    gui_headless_set_size(a->win, 1100, 1050, 1.0f);
    settle(a);
}

static void zw_backup_test_reveal(struct app *a, struct node *n)
{
    CHECK("opening Backup uses the session's single phrase info query and keeps the grid hidden",
          zw_backup_test_open(a) && zw_backup_test_hidden(a) &&
          zw_mock_calls(n->mock, "z_getphraseinfo") == 1 && !zw_mock_calls(n->mock, "z_getrecoveryphrase"));
    zw_backup_test_layout(a);
    CHECK("Show phrase reveals the numbered words", zw_backup_test_show(a));
    zw_backup_test_grid(a);
    int at = gui_tree_find(a->tree, "backup_word1");
    const struct gui_node *cell = at >= 0 ? &a->tree->nodes[at] : NULL;
    unsigned off = cell ? cell->text_off : 0, len = cell ? cell->text_len : 0;
    zw_backup_erase_words(a);
    CHECK("the old tree text and phrase storage are zeroed before repaint",
          len && zw_backup_test_zero(a->tree->text + off, len) && zw_backup_test_empty(a));
    zw_backup_redraw(a);
    render(a);
    CHECK("Hide erases the words and collapses the grid",
          zw_backup_test_show(a) && chooser_click(a, "phrase_hide") && zw_backup_test_empty(a) &&
          zw_backup_test_hidden(a));
}

static void zw_backup_test_leave(struct app *a, struct node *n)
{
    CHECK("the phrase can be shown again", zw_backup_test_show(a));
    gui_ui_input_set(a->ui, ZW_PHRASE_INPUT, PHRASE_FIXTURE);
    press_shortcut(a, GUI_KEY_ESCAPE, 0);
    CHECK("Escape wipes both secrets without leaving Backup", a->screen == ZW_SCREEN_BACKUP &&
          zw_backup_test_hidden(a) && zw_backup_test_empty(a));
    CHECK("the wallet starts an explicit reveal", chooser_click(a, "phrase_show"));
    set_screen(a, ZW_SCREEN_HOME);
    settle(a);
    CHECK("a reveal reply arriving after navigation is discarded", zw_backup_test_empty(a));
    CHECK("Backup can reopen from the Home reminder after navigation", chooser_click(a, "backup_open"));
    settle(a);
    CHECK("the user can reveal before leaving Backup again", zw_backup_test_show(a));
    gui_ui_input_set(a->ui, ZW_PHRASE_INPUT, PHRASE_FIXTURE);
    CHECK("switching tabs immediately wipes both revealed secrets",
          chooser_click(a, "nav_receive") && zw_backup_test_empty(a));
    CHECK("reentering Backup keeps the cached metadata and hides the grid", zw_backup_test_open(a) &&
          zw_backup_test_hidden(a) && zw_mock_calls(n->mock, "z_getphraseinfo") == 1);
}

static bool zw_backup_restore_secret_text(struct app *a)
{
    int at = gui_tree_find(a->tree, ZW_PHRASE_INPUT);
    const struct gui_node *n = at >= 0 ? &a->tree->nodes[at] : NULL;
    return n && n->ikind == GUI_IN_TEXT && (n->flags & GUI_F_SECRET) &&
           n->style == GS_BACKUP_INPUT && n->h == 76;
}

static void zw_backup_test_quiz(struct app *a, struct node *n)
{
    const uint8_t *q = a->phrase.asked;
    for (size_t i = 0; i < ZW_BACKUP_CHECKS; i++)
        gui_ui_input_set(a->ui, zw_backup_quiz_ids[i], q[i] == 23 ? "  ART " : "  ABANDON  ");
    gui_ui_input_set(a->ui, zw_backup_quiz_ids[1], "paper");
    CHECK("two correct answers cannot verify a phrase", chooser_click(a, "backup_check") &&
          strstr(zw_backup_test_text(a, "backup_check_error"), "doesn't match") &&
          !a->phrase.verified && !zw_backup_read_written(n->dir, PHRASE_ID));
    CHECK("a wrong write-down answer is the warn tone", zw_backup_error_warn(a));
    gui_ui_input_set(a->ui, zw_backup_quiz_ids[1], q[1] == 23 ? "\t ArT \t" : "\t AbAnDoN \t");
    CHECK("three case-insensitive trimmed answers verify and cleanse the phrase and quiz",
          chooser_click(a, "backup_check") && a->phrase.verified && zw_backup_test_empty(a) &&
          !strcmp(zw_backup_test_text(a, "backup_verified"), "Recovery phrase verified and recorded.") &&
          zw_backup_verified_ok(a));
    CHECK("the state file consists of the public fingerprint", zw_backup_read_written(n->dir, PHRASE_ID) &&
          !zw_backup_read_written(n->dir, "cafebeef"));
}

static void zw_backup_test_start_quiz(struct app *a, struct node *n)
{
    CHECK("I wrote it down opens the in-card paper quiz and hides the grid",
          zw_backup_test_open(a) && zw_backup_test_show(a) && chooser_click(a, "backup_wrote") &&
          gui_tree_find(a->tree, "backup_quiz") >= 0 && gui_tree_find(a->tree, "backup_grid") < 0);
    if (!a->phrase.checking) return;
    const uint8_t *q = a->phrase.asked;
    CHECK("the quiz selects three distinct positions in order", q[0] < q[1] && q[1] < q[2] && q[2] < ZW_BACKUP_WORDS);
    CHECK("quiz fields are Greenback secret inputs", zw_backup_quiz_input(a));
    zw_backup_test_quiz(a, n);
}

static void zw_backup_test_move(struct app *a, struct node *n)
{
    set_screen(a, ZW_SCREEN_HOME);
    render(a);
    CHECK("the verified wallet shows the funded older-address reminder",
          strstr(zw_backup_test_text(a, "backup_reminder_text"), "Some older addresses"));
    CHECK("Move selects the funded legacy address on Send without sending", zw_backup_test_open(a) &&
          zw_backup_move_row(a) &&
          chooser_click(a, "phrase.move.0") && a->screen == ZW_SCREEN_SEND &&
          !strcmp(a->model.send->form.from, SEND_T1) && !zw_mock_calls(n->mock, "z_sendmany"));
    write_file(n->dir, "listunspent.json", "[]");
    set_screen(a, ZW_SCREEN_HOME);
    enqueue(a, ZW_Q_BALANCES);
    settle(a);
    CHECK("after funded legacy addresses are gone, the verified Home reminder clears",
          gui_tree_find(a->tree, "backup_reminder") < 0 && a->phrase.coverage.n == 0);
}

static void zw_backup_test_restore_counter(struct app *a, struct node *n)
{
    CHECK("the restore counter starts empty and Restore is disabled", zw_backup_test_open(a) &&
          zw_backup_restore_secret_text(a) &&
          !strcmp(zw_backup_test_text(a, "backup_word_count"), "Enter 24 words separated by spaces.") &&
          !chooser_click(a, "phrase_restore"));
    CHECK("an empty restore field is muted and has no busy bar",
          zw_backup_hint_is(a, GS_BACKUP_MUTED) && gui_tree_find(a->tree, "backup_restore_bar") < 0);
    gui_ui_input_set(a->ui, ZW_PHRASE_INPUT, "abandon art");
    render(a);
    CHECK("the counter updates on input and rejects a short phrase",
          !strcmp(zw_backup_test_text(a, "backup_word_count"), "2 of 24 words") && !chooser_click(a, "phrase_restore"));
    CHECK("a short phrase stays muted", zw_backup_hint_is(a, GS_BACKUP_MUTED));
    gui_ui_input_set(a->ui, ZW_PHRASE_INPUT, PHRASE_FIXTURE " art");
    render(a);
    CHECK("Restore is disabled with more than 24 words",
          strstr(zw_backup_test_text(a, "backup_word_count"), "25 words") && !chooser_click(a, "phrase_restore"));
    CHECK("more than 24 words is the warn tone", zw_backup_hint_is(a, GS_BACKUP_WARN));
    static const char multi[] = "  " PHRASE_FOUR "\n" PHRASE_FOUR PHRASE_FOUR PHRASE_FOUR PHRASE_FOUR
                                "abandon abandon abandon art  ";
    gui_clipboard_set_text(a->win, multi, sizeof(multi) - 1);
    gui_ui_focus(a->ui, ZW_PHRASE_INPUT);
    press_shortcut(a, GUI_KEY_A, GUI_MOD_CTRL);
    press_shortcut(a, GUI_KEY_V, GUI_MOD_CTRL);
    gui_clipboard_set_text(a->win, "", 0);
    CHECK("24 words ready is the ok tone", zw_backup_hint_is(a, GS_BACKUP_OK));
    CHECK("24 words enable Restore and open a confirmation before any RPC",
          !strcmp(zw_backup_test_text(a, "backup_word_count"), "24 words ready") &&
          chooser_click(a, "phrase_restore") && a->model.menu == ZW_MENU_RESTORE &&
          strstr(zw_backup_test_text(a, "backup_question"), "rescans the blockchain") &&
          !zw_mock_calls(n->mock, "z_restorefromphrase"));
    CHECK("Cancel returns to the typed draft without restoring", chooser_click(a, "backup_cancel") &&
          a->phrase.restore_words == ZW_BACKUP_WORDS && !zw_mock_calls(n->mock, "z_restorefromphrase"));
}

static void zw_backup_test_restore(struct app *a, struct node *n)
{
    zw_backup_test_restore_counter(a, n);
    write_file(n->dir, "z_restorefromphrase.json",
               "{\"fingerprint\":\"cafebeef\",\"transparent\":[\"t1\",\"t2\"],\"sapling\":[\"zs1\"]}");
    write_file(n->dir, "z_getphraseinfo.json",
               "{\"available\":true,\"fingerprint\":\"cafebeef\",\"not_covered\":[\"t3\",\"zs2\"]}");
    unsigned infos = zw_mock_calls(n->mock, "z_getphraseinfo");
    unsigned balances = zw_mock_calls(n->mock, "listunspent");
    CHECK("confirming scrubs the draft before the rescan and disables another restore",
          chooser_click(a, "phrase_restore") &&
          chooser_click(a, "backup_confirm") && !chooser_click(a, "phrase_restore") &&
          zw_backup_test_input_zero(a, ZW_PHRASE_INPUT) &&
          !strcmp(zw_backup_test_text(a, "backup_word_count"), "Restoring... Keep ZClassic open.") &&
          gui_tree_find(a->tree, "backup_restore_bar") >= 0);
    set_screen(a, ZW_SCREEN_HOME);
    settle(a);
    CHECK("the rescan completes after leaving Backup and sends one normalized argument",
          zw_mock_calls(n->mock, "z_restorefromphrase") == 1 &&
          zw_mock_saw(n->mock, "\"z_restorefromphrase\",\"params\":[\"" PHRASE_FIXTURE "\"]") &&
          zw_backup_test_empty(a));
    CHECK("restore reports the history count and refreshes balances and the new fingerprint",
          !strcmp(a->phrase.message, "Restore finished: 3 address(es) with history found.") &&
          !strcmp(a->phrase.fingerprint, "cafebeef") && !a->phrase.verified &&
          zw_mock_calls(n->mock, "z_getphraseinfo") == infos + 1 &&
          zw_mock_calls(n->mock, "listunspent") > balances);
}

static void zw_backup_test_failure(struct app *a, struct node *n)
{
    CHECK("the restore screen can reopen after the rescan", zw_backup_test_open(a));
    write_file(n->dir, "z_restorefromphrase.err", "-8\tInvalid word art in " PHRASE_FIXTURE);
    gui_ui_input_set(a->ui, ZW_PHRASE_INPUT, PHRASE_FIXTURE);
    render(a);
    bool requested = chooser_click(a, "phrase_restore") && chooser_click(a, "backup_confirm");
    settle(a);
    CHECK("restore errors cannot echo submitted words and the input is wiped", requested &&
          !strcmp(zw_backup_test_text(a, "backup_message"), "Invalid recovery phrase or checksum.") &&
          zw_backup_test_empty(a));
    remove_file(n->dir, "z_restorefromphrase.err");
    write_file(n->dir, "z_getrecoveryphrase.json", "{\"phrase\":\"" PHRASE_FIXTURE "\",\"fingerprint\":\"cafebeef\"}");
    CHECK("the phrase can be revealed before losing the connection", zw_backup_test_show(a));
    gui_ui_input_set(a->ui, ZW_PHRASE_INPUT, PHRASE_FIXTURE);
    zw_mock_set_auth(n->mock, "offline:fixture");
    enqueue(a, ZW_Q_CHAIN);
    settle(a);
    CHECK("disconnect wipes both secrets and retires Backup", a->screen == ZW_SCREEN_HOME &&
          !a->model.phrase_supported && a->model.conn != ZW_CONN_ONLINE && zw_backup_test_empty(a));
}

static bool zw_backup_test_connect(struct app *a, struct node *n, const struct connection_options *connections)
{
    a->connections = connections;
    a->o = &n->opt;
    n->opt.qa_frames = 1;
    n->opt.backend = GUI_BACKEND_HEADLESS;
    n->opt.width = 1100;
    n->opt.height = 1050;
    char err[64];
    if (!open_window(a, err, sizeof(err)) || !prepare_session(a)) return false;
    start_session(a, NULL);
    zw_send_open_store(a->model.send, n->dir);
    a->running = true;
    settle(a);
    return a->model.conn == ZW_CONN_ONLINE;
}

static void zw_backup_test_write_rpc(struct node *n)
{
    write_beta15_token_fixture(n);
    remove_file(n->dir, "written-phrase.txt");
    remove_file(n->dir, "z_restorefromphrase.err");
    write_file(n->dir, "listunspent.json",
               "[{\"address\":\"" SEND_T1 "\",\"amount\":2,\"confirmations\":8},"
               "{\"address\":\"zero\",\"amount\":0,\"confirmations\":8}]");
    write_file(n->dir, "z_getphraseinfo.json", "{\"available\":true,\"fingerprint\":\"" PHRASE_ID
               "\",\"not_covered\":[\"zero\",\"" SEND_T1 "\",\"another-empty\"]}");
    write_file(n->dir, "z_getrecoveryphrase.json",
               "{\"phrase\":\"" PHRASE_FIXTURE "\",\"fingerprint\":\"" PHRASE_ID "\"}");
}

static void zw_backup_test_file(struct app *a, struct node *n, bool legacy)
{
    const char *path = "C:\\Backups\\wallet-ux5.dat";
    const char *wire = legacy ? "\"backupwallet\",\"params\":[\"wallet-ux5.dat\"]" :
                               "\"backupwallet\",\"params\":[\"C:\\\\Backups\\\\wallet-ux5.dat\"]";
    n->opt.backend = GUI_BACKEND_AUTO;
    n->opt.qa_frames = 0;
    write_file(n->dir, "backupwallet.json", legacy ? "\"C:\\\\Node\\\\backups\\\\wallet-ux5.dat\"" : "null");
    CHECK("choosing a wallet backup queues the operation and gives immediate status",
          zw_backup_file_submit(a, path) && a->phrase.pending == ZW_BACKUP_FILE &&
          !strcmp(a->phrase.file_message, "Creating wallet backup..."));
    settle(a);
    CHECK("the worker sends backupwallet to the selected endpoint and reports success",
          zw_mock_calls(n->mock, "backupwallet") == 1 && zw_mock_saw(n->mock, wire) &&
          a->phrase.pending == ZW_PHRASE_IDLE && strstr(a->phrase.file_message, "backup saved"));
    write_file(n->dir, "backupwallet.err", "-8\tfixture duplicate");
    bool queued = zw_backup_file_submit(a, path);
    settle(a);
    CHECK("backup failure gives clear status", queued &&
          strstr(a->phrase.file_message, "backup with that name already exists"));
    remove_file(n->dir, "backupwallet.err");
    n->opt.backend = GUI_BACKEND_HEADLESS;
    n->opt.qa_frames = 1;
}

static void zw_backup_test_restart(struct app *a, struct node *n, const struct connection_options *connections)
{
    release_session(a);
    gui_window_close(a->win);
    *a = (struct app){0};
    CHECK("restarting automatically loads the written fingerprint", zw_backup_test_connect(a, n, connections) &&
          a->model.phrase_supported && a->phrase.verified && gui_tree_find(a->tree, "backup_reminder") < 0);
    if (!a->model.phrase_supported) return;
    zw_backup_test_restore(a, n);
    zw_backup_test_failure(a, n);
}

static void zw_backup_test_beta15(void)
{
    struct node n;
    struct app a = {0};
    const struct connection_options connections = {.launch = &n.opt};
    bool ready = legacy_start(&n, NULL, "phrase_beta15", "rpcuser=u\nrpcpassword=p\n", "u:p");
    if (ready) {
        zw_backup_test_write_rpc(&n);
        ready = zw_backup_test_connect(&a, &n, &connections);
    }
    CHECK("the Beta15 fixture auto-probes support, availability and the fingerprint", ready &&
          a.model.phrase_supported && a.phrase.available && !strcmp(a.phrase.fingerprint, PHRASE_ID));
    if (ready && a.model.phrase_supported) {
        CHECK("only funded uncovered addresses are retained and the write-down reminder is visible",
              a.phrase.coverage.n == 1 && !strcmp(a.phrase.coverage.addresses[0], SEND_T1) &&
              strstr(zw_backup_test_text(&a, "backup_reminder_text"), "Write down your 24-word"));
        zw_backup_test_reveal(&a, &n);
        zw_backup_test_leave(&a, &n);
        zw_backup_test_file(&a, &n, true);
        zw_backup_test_start_quiz(&a, &n);
        zw_backup_test_move(&a, &n);
        zw_backup_test_restart(&a, &n, &connections);
    }
    app_case_down(&a, &n);
}

static void zw_backup_test_cap(struct node *n)
{
    struct zw_phrase_job job = {.op = ZW_PHRASE_INFO, .profile = n->opt.profile, .port = n->port};
    struct zw_balances balances = {0};
    snprintf(job.datadir, sizeof(job.datadir), "%s", n->dir);
    char reply[2048] = "{\"available\":true,\"fingerprint\":\"" PHRASE_ID "\",\"not_covered\":[\"unfunded\"";
    size_t o = strlen(reply);
    for (unsigned i = 0; i < 40; i++) {
        struct zw_bal_row *r = &balances.rows[balances.n++];
        snprintf(r->addr, sizeof(r->addr), "tfixture%02u", i);
        r->zat = 1;
        o += (size_t)snprintf(reply + o, sizeof(reply) - o, ",\"%s\"", r->addr);
    }
    snprintf(reply + o, sizeof(reply) - o, ",\"tfixture00\"]}");
    write_file(n->dir, "z_getphraseinfo.json", reply);
    struct zw_result r = {0};
    zw_phrase_rpc(n->rpc, &job, &r);
    struct zw_phrase_view view = {.uncovered = r.phrase_uncovered};
    zw_backup_coverage_update(&view, &balances);
    CHECK("coverage keeps only the first 32 unique funded rows and reports overflow", r.err == ZW_OK &&
          view.coverage.n == ZW_BACKUP_FUNDED && view.coverage.more &&
          !strcmp(view.coverage.addresses[0], "tfixture00") &&
          !strcmp(view.coverage.addresses[ZW_BACKUP_FUNDED - 1], "tfixture31"));
    zw_result_release(&r);
}

static void test_native_lock_methods(struct node *n)
{
    struct zw_phrase_job job = {
        .op = ZW_LOCK_UNLOCK, .profile = ZW_PROFILE_Z23, .port = n->port,
        .params = "[\"native fixture pass\",3600]",
    };
    zw_copy(job.datadir, sizeof(job.datadir), n->dir);
    write_file(n->dir, "walletunlock.json", "{\"locked\":false,\"encrypted\":true}");
    struct zw_result r = {0};
    zw_phrase_rpc(n->rpc, &job, &r);
    CHECK("native Z23 uses walletunlock with the selected timeout", r.err == ZW_OK &&
          zw_mock_saw(n->mock, "\"walletunlock\",\"params\":[\"native fixture pass\",3600]"));
    zw_copy(job.params, sizeof(job.params), "[\"native fixture pass\"]");
    job.op = ZW_LOCK_ENCRYPT;
    write_file(n->dir, "walletencrypt.json", "{\"locked\":true,\"encrypted\":true}");
    zw_phrase_rpc(n->rpc, &job, &r);
    memory_cleanse(job.params, sizeof(job.params));
    CHECK("native Z23 uses walletencrypt with one parameter", r.err == ZW_OK &&
          zw_mock_saw(n->mock, "\"walletencrypt\",\"params\":[\"native fixture pass\"]"));
    CHECK("generic wallet reads cannot call the security RPCs",
          zw_rpc_call(n->rpc, "walletlock", "[]", NULL, &r.rpc) == ZW_ERR_RPC &&
          !zw_mock_calls(n->mock, "walletlock"));
}

static void test_native_lock_posture(void)
{
    struct node n;
    if (!node_start(&n, NULL, "lock_native")) {
        CHECK("native security fixture starts", false);
        node_stop(&n);
        return;
    }
    n.opt.profile = ZW_PROFILE_Z23;
    struct zw_wallet w = reported_holdings(&n, "\"spendable_zat\":0,\"encrypted\":true,\"locked\":true");
    CHECK("native walletsummary reports a locked encrypted wallet", w.lock_known && w.encrypted && w.locked);
    w = reported_holdings(&n, "\"spendable_zat\":0,\"encrypted\":true,\"locked\":false");
    CHECK("native walletsummary reports unlocked without extra RPCs",
          w.lock_known && w.encrypted && !w.locked && zw_mock_request_count(n.mock) == 2);
    w = reported_holdings(&n, "\"spendable_zat\":0");
    CHECK("old native summaries leave lock status unknown", !w.lock_known);
    test_native_lock_methods(&n);
    node_stop(&n);
}

static void test_legacy_lock_posture(struct node *n)
{
    static const char *const replies[] = {
        "{\"version\":2010215}",
        "{\"version\":2010215,\"unlocked_until\":0}",
        "{\"version\":2010215,\"unlocked_until\":2100000000}",
    };
    for (unsigned i = 0; i < sizeof(replies) / sizeof(*replies); i++) {
        struct zw_result r = {0};
        write_file(n->dir, "getinfo.json", replies[i]);
        CHECK("Beta15 lock posture comes from getinfo", zw_query_run(n->rpc, ZW_Q_INFO, &r) == ZW_OK &&
              r.wallet.lock_known && r.wallet.encrypted == (i != 0) && r.wallet.locked == (i == 1));
    }
    CHECK("lock posture does not depend on getwalletinfo", !zw_mock_calls(n->mock, "getwalletinfo"));
    write_file(n->dir, "getinfo.json", replies[0]);
}

#define PASS_FIXTURE "mock \"pass\" \\ phrase"
#define PASS_JSON "mock \\\"pass\\\" \\\\ phrase"

static bool lock_test_open(struct app *a)
{
    return chooser_click(a, "nav_more") && chooser_click(a, "mf_lock");
}

static void test_encrypt_wallet(struct app *a, struct node *n)
{
    CHECK("File opens Encrypt wallet with two secret fields", lock_test_open(a) &&
          a->model.menu == ZW_MENU_ENCRYPT && gui_tree_find(a->tree, ZW_PASS_CONFIRM) >= 0);
    gui_ui_input_set(a->ui, ZW_PASS_INPUT, PASS_FIXTURE);
    gui_ui_input_set(a->ui, ZW_PASS_CONFIRM, "different pass");
    size_t calls = zw_mock_request_count(n->mock);
    CHECK("mismatched passphrases are rejected and both inputs are wiped", chooser_click(a, "lk_submit") &&
          gui_tree_find(a->tree, "lk_error") >= 0 && zw_mock_request_count(n->mock) == calls &&
          zw_backup_test_input_zero(a, ZW_PASS_INPUT) && zw_backup_test_input_zero(a, ZW_PASS_CONFIRM));
    gui_ui_input_set(a->ui, ZW_PASS_INPUT, PASS_FIXTURE);
    gui_ui_input_set(a->ui, ZW_PASS_CONFIRM, PASS_FIXTURE);
    write_file(n->dir, "encryptwallet.json", "null");
    write_file(n->dir, "getinfo.json", "{\"unlocked_until\":0}");
    CHECK("confirmation wipes both fields before the reply is applied", chooser_click(a, "lk_submit") &&
          zw_backup_test_input_zero(a, ZW_PASS_INPUT) && zw_backup_test_input_zero(a, ZW_PASS_CONFIRM));
    settle(a);
    CHECK("encryptwallet receives the escaped passphrase once and refreshes the lock state",
          zw_mock_calls(n->mock, "encryptwallet") == 1 &&
          zw_mock_saw(n->mock, "\"encryptwallet\",\"params\":[\"" PASS_JSON "\"]") &&
          a->model.wallet.locked && a->model.menu == ZW_MENU_NONE);
}

static void test_unlock_wallet(struct app *a, struct node *n)
{
    set_screen(a, ZW_SCREEN_SEND);
    render(a);
    CHECK("Send opens Unlock wallet in one click", chooser_click(a, "s_unlock") &&
          a->model.menu == ZW_MENU_UNLOCK && a->model.lock_timeout == 0);
    write_file(n->dir, "walletpassphrase.err", "-14\tWrong passphrase: " PASS_FIXTURE);
    gui_ui_input_set(a->ui, ZW_PASS_INPUT, PASS_FIXTURE);
    CHECK("submitting an unlock immediately wipes its input", chooser_click(a, "lk_submit") &&
          zw_backup_test_input_zero(a, ZW_PASS_INPUT));
    settle(a);
    CHECK("wrong passphrase leaves a safe inline error and the dialog open",
          a->model.menu == ZW_MENU_UNLOCK && strstr(zw_backup_test_text(a, "lk_error"), "Check your passphrase") &&
          !strstr(zw_backup_test_text(a, "lk_error"), PASS_FIXTURE) &&
          zw_mock_saw(n->mock, "\"walletpassphrase\",\"params\":[\"" PASS_JSON "\",300]"));
    remove_file(n->dir, "walletpassphrase.err");
    write_file(n->dir, "walletpassphrase.json", "null");
    write_file(n->dir, "getinfo.json", "{\"unlocked_until\":2100000000}");
    CHECK("the timeout choice is selectable after a failed attempt", chooser_click(a, "lock.1"));
    gui_ui_input_set(a->ui, ZW_PASS_INPUT, PASS_FIXTURE);
    CHECK("retry wipes the passphrase too", chooser_click(a, "lk_submit") && zw_backup_test_input_zero(a, ZW_PASS_INPUT));
    settle(a);
    CHECK("the worker sends the chosen timeout and refreshes the unlocked state",
          zw_mock_saw(n->mock, "\"walletpassphrase\",\"params\":[\"" PASS_JSON "\",900]") &&
          a->model.wallet.encrypted && !a->model.wallet.locked && a->model.menu == ZW_MENU_NONE &&
          gui_tree_find(a->tree, "s_unlock") < 0);
}

static void test_lock_wallet(struct app *a, struct node *n)
{
    CHECK("Backup can reveal the recovery phrase before locking", zw_backup_test_open(a) && zw_backup_test_show(a));
    write_file(n->dir, "walletlock.json", "null");
    write_file(n->dir, "getinfo.json", "{\"unlocked_until\":0}");
    write_file(n->dir, "z_getphraseinfo.json",
               "{\"available\":false,\"fingerprint\":\"" PHRASE_ID "\",\"not_covered\":[]}");
    CHECK("locking via File immediately wipes the revealed words", lock_test_open(a) && zw_backup_test_empty(a));
    settle(a);
    CHECK("walletlock sends an empty array and refreshes locked posture",
          zw_mock_saw(n->mock, "\"walletlock\",\"params\":[]") && a->model.wallet.locked);
    CHECK("Backup offers Unlock wallet when the phrase is unavailable",
          !a->phrase.available && chooser_click(a, "backup_unlock"));
    gui_ui_input_set(a->ui, ZW_PASS_INPUT, PASS_FIXTURE);
    press_shortcut(a, GUI_KEY_ESCAPE, 0);
    CHECK("Escape cleanses the unlock input and sends no passphrase", a->model.menu == ZW_MENU_NONE &&
          zw_backup_test_input_zero(a, ZW_PASS_INPUT) && zw_mock_calls(n->mock, "walletpassphrase") == 2);
}

static void test_wallet_lock_dialog(void)
{
    struct node n;
    struct app a = {0};
    const struct connection_options connections = {.launch = &n.opt};
    bool ready = legacy_start(&n, NULL, "lock_beta15", "rpcuser=u\nrpcpassword=p\n", "u:p");
    if (ready) {
        zw_backup_test_write_rpc(&n);
        remove_file(n.dir, "walletpassphrase.err");
        test_legacy_lock_posture(&n);
        ready = zw_backup_test_connect(&a, &n, &connections);
    }
    CHECK("Beta15 security fixture opens", ready);
    if (ready) {
        /* The window stays headless. Admit simulated owner clicks at the RPC boundary. */
        n.opt.qa_frames = 0;
        n.opt.backend = GUI_BACKEND_AUTO;
        a.model.owner_interactive = true;
        test_encrypt_wallet(&a, &n);
        test_unlock_wallet(&a, &n);
        test_lock_wallet(&a, &n);
    }
    app_case_down(&a, &n);
}

#undef PASS_JSON
#undef PASS_FIXTURE

static void zw_backup_test_native(void)
{
    struct node n;
    struct app a = {0};
    const struct connection_options connections = {.launch = &n.opt};
    bool ready = node_start(&n, NULL, "phrase_native");
    if (ready) {
        zw_backup_test_write_rpc(&n);
        write_file(n.dir, "walletsummary.json", "{\"schema\":\"zcl.wallet_summary.v1\",\"spendable_zat\":0}");
        remove_file(n.dir, "z_getphraseinfo.json");
        n.opt.profile = ZW_PROFILE_Z23;
        ready = zw_backup_test_connect(&a, &n, &connections);
    }
    CHECK("Z23 method-not-found is probed once and keeps Backup and its reminder hidden", ready &&
          !a.model.phrase_supported && zw_mock_calls(n.mock, "z_getphraseinfo") == 1 &&
          gui_tree_find(a.tree, "nav_backup") < 0 && gui_tree_find(a.tree, "backup_reminder") < 0);
    if (ready) {
        CHECK("More opens the unsupported dialog on Z23", chooser_click(&a, "nav_more") && chooser_click(&a, "mf_phrase"));
        CHECK("unsupported Z23 nodes explain why Backup is unavailable",
              !strcmp(zw_backup_test_text(&a, "backup_question"), zw_backup_unsupported));
        press_shortcut(&a, GUI_KEY_ESCAPE, 0);
        write_file(n.dir, "z_getphraseinfo.json",
                   "{\"available\":false,\"fingerprint\":\"" PHRASE_ID "\",\"not_covered\":[]}");
        refresh_now(&a);
        settle(&a);
        CHECK("a supported Z23 connection with an unavailable phrase can restore",
              a.model.phrase_supported && !a.phrase.available && zw_backup_test_open(&a) &&
              gui_tree_find(a.tree, "phrase_restore") >= 0 && gui_tree_find(a.tree, "phrase_show") < 0);
        write_file(n.dir, "z_getphraseinfo.json",
                   "{\"available\":true,\"fingerprint\":\"" PHRASE_ID "\",\"not_covered\":[]}");
        CHECK("reopening Backup leaves cached availability alone", zw_backup_test_open(&a) && !a.phrase.available);
        refresh_now(&a);
        settle(&a);
        CHECK("explicit refresh updates phrase availability", a.phrase.available);
        zw_backup_test_file(&a, &n, false);
        CHECK("the Z23-compatible fixture can reveal its phrase", zw_backup_test_show(&a));
        gui_ui_input_set(a.ui, ZW_PHRASE_INPUT, PHRASE_FIXTURE);
        const struct gui_event close = {.type = GUI_EV_CLOSE};
        handle_event(&a, &close);
        CHECK("closing the window cleanses both secrets", !a.running && zw_backup_test_empty(&a));
        zw_backup_test_cap(&n);
    }
    app_case_down(&a, &n);
}

#undef PHRASE_ID
#undef PHRASE_SHORT_ID
#undef PHRASE_FIXTURE
#undef PHRASE_FOUR

static const char *zw_testnet_mock_wallet(struct node *n)
{
#if defined(_WIN32)
    const char *base = ZW_TESTNET_HOME "/roaming/ZClassic";
#else
    const char *base = ZW_TESTNET_HOME "/.zclassic";
#endif
    char dir[ZW_PATH], text[160];
    snprintf(dir, sizeof(dir), "%s/testnet3", base);
    mkdirs(dir);
    zw_mock_write_cookie(dir, COOKIE);
    struct zw_options o = {.profile = ZW_PROFILE_TESTNET};
    struct zw_endpoint ep = {0};
    remove_file(base, "zclassic.conf");
    CHECK("legacy testnet uses its own cookie and the public testnet port",
          zw_locate(&o, &ep, NULL) && ep.profile == ZW_PROFILE_ZCLASSICD && ep.port == 18023 &&
          ep.testnet && !ep.regtest && !strcmp(ep.cookie_dir, dir));
    zw_endpoint_wipe(&ep);
    snprintf(text, sizeof(text), "rpcport=%u\n", (unsigned)n->port);
    write_file(base, "zclassic.conf", text);
    zw_mock_write_cookie(base, COOKIE);
    snprintf(o.datadir, sizeof(o.datadir), "%s", base);
    CHECK("a legacy override reads the parent config and the testnet cookie",
          zw_locate(&o, &ep, NULL) && ep.port == n->port && !strcmp(ep.cookie_dir, dir));
    remove_file(base, ".cookie");
    zw_endpoint_wipe(&ep);
    write_file(n->dir, "getblockchaininfo.json", "{\"chain\":\"main\"}");
    write_file(n->dir, "getnetworkinfo.json", "{\"connections\":1}");
    write_file(n->dir, "getinfo.json", "{\"testnet\":true}");
    write_file(n->dir, "getwalletsummary.json", "{\"private\":\"12.5\",\"transparent\":\"0\",\"total\":\"12.5\"}");
    write_file(n->dir, "z_listunspent.json", "[{\"address\":\"" ZW_TESTNET_Z "\",\"amount\":12.5,\"confirmations\":20}]");
    write_file(n->dir, "z_listaddresses.json", "[\"" ZW_TESTNET_Z "\"]");
    write_file(n->dir, "listunspent.json", "[]");
    write_file(n->dir, "z_getphraseinfo.json", "{\"available\":true,\"not_covered\":[],\"fingerprint\":\"cafebeef\"}");
    write_file(n->dir, "z_sendmany.json", "\"5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e\"");
    return base;
}

static void zw_testnet_exercise_send(struct app *a, struct node *n)
{
    set_screen(a, ZW_SCREEN_SEND);
    render(a);
    zw_send_prefill_from(a->model.send, ZW_TESTNET_Z);
    snprintf(a->model.send->form.to[0].addr, sizeof(a->model.send->form.to[0].addr), "%s", ZW_TESTNET_T);
    snprintf(a->model.send->form.to[0].amount, sizeof(a->model.send->form.to[0].amount), "1");
    send_action(a, "send.review");
    render(a);
    CHECK("public testnet Send can review a valid ZCT payment",
          a->model.send->dlg == ZW_DLG_CONFIRM && gui_tree_find(a->tree, "s_read_only") < 0);
    const char *params = "[\"" ZW_TESTNET_Z "\",[{\"address\":\"" ZW_TESTNET_T "\",\"amount\":1}]]";
    struct zw_sender *sender = zw_sender_start(a->win, a->o, &a->model, params, params);
    CHECK("the public testnet send runner starts", sender != NULL);
    if (!sender) return;
    uint64_t deadline = zw_monotonic_ms() + 3000;
    while (!zw_sender_finished(sender) && zw_monotonic_ms() < deadline)
        platform_sleep_ms(5); /* real-clock: waits for the fixture's loopback response */
    struct zw_send_status status = {0};
    zw_sender_poll(sender, &status);
    CHECK("the pinned runner submits to the testnet wallet",
          status.phase == ZW_SP_SENT && zw_mock_calls(n->mock, "z_sendmany") == 1);
    zw_sender_free(sender);
    send_action(a, "send.close");
}

static void zw_testnet_connect_mock(struct app *a, struct node *n)
{
    settle(a);
    CHECK("public testnet rejects a mainnet reply before reading wallet data",
          !a->model.have_wallet && !zw_mock_calls(n->mock, "getwalletsummary"));
    char chain[144];
    snprintf(chain, sizeof(chain), "{\"chain\":\"test\",\"blocks\":50,\"headers\":50,\"tiptime\":%lld}", (long long)wall_s());
    write_file(n->dir, "getblockchaininfo.json", chain);
    refresh_now(a);
    settle(a);
    CHECK("public testnet connects to its own live wallet and chain",
          a->model.have_wallet && a->model.port == n->port && a->model.testnet &&
          !a->model.regtest && !strcmp(a->model.chain.chain, "test"));
    chooser_check_title("TESTNET - Z23 Wallet v" ZW_VERSION);
}

static void zw_testnet_round_trip(struct app *a, struct node *n)
{
    const struct zw_options *launch = a->o;
    snprintf(a->model.send->form.to[0].addr, sizeof(a->model.send->form.to[0].addr), "%s", SEND_T1);
    a->model_dirty = true;
    render(a);
    bool switched = click_connection(a, "connection_testnet");
    CHECK("Edit switches to public testnet and clears the mainnet draft",
          switched && a->o->profile == ZW_PROFILE_TESTNET &&
          a->model.connection_choice == ZW_CONNECTION_PUBLIC_TESTNET && !a->model.have_wallet &&
          !a->model.send->form.to[0].addr[0]);
    if (a->o->profile != ZW_PROFILE_TESTNET) return;
    zw_testnet_connect_mock(a, n);
    zw_testnet_exercise_send(a, n);
    set_screen(a, ZW_SCREEN_RECEIVE);
    settle(a);
    CHECK("Receive shows the testnet wallet's own address",
          !strcmp(gui_ui_get(a->ui, "receive.address"), ZW_TESTNET_Z) && gui_tree_find(a->tree, "r_copy") >= 0);
    CHECK("Recovery phrase is enabled and queries the public testnet wallet",
          zw_backup_test_open(a) && a->model.phrase_supported && a->phrase.available);
    set_screen(a, ZW_SCREEN_HOME);
    CHECK("Return to launch settings restores the exact mainnet options",
          click_connection(a, "connection_return") && a->o == launch && !a->model.have_chain);
    settle(a);
    CHECK("the original mainnet wallet reconnects",
          a->model.have_wallet && a->model.port == launch->rpcport && !strcmp(a->model.chain.chain, "main"));
}

static void zw_testnet_chooser(void)
{
    zw_testnet_fixture_env();
    struct app a;
    struct node ordinary, testnet;
    bool ready = app_case_up(&a, &ordinary, "testnet_main");
    CHECK("testnet chooser mainnet fixture starts", ready);
    if (ready) {
        ready = node_start(&testnet, NULL, "testnet_public");
        CHECK("public testnet mock node starts", ready);
        if (ready) {
            struct connection_options connections;
            ordinary.opt.qa_frames = 1;
            connection_options_init(&connections, a.o);
            a.connections = &connections;
            const char *base = zw_testnet_mock_wallet(&testnet);
            zw_testnet_round_trip(&a, &testnet);
            remove_file(base, "zclassic.conf");
            remove_file(base, "testnet3/.cookie");
        }
        node_stop(&testnet);
    }
    app_case_down(&a, &ordinary);
    hermetic_env();
}

#define ZW_FAUCET_TEST_CHALLENGE "0123456789abcdef0123456789abcdef"

static void zw_faucet_test_units(void)
{
    static const uint8_t expected[32] = {
        0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae, 0x22, 0x23,
        0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00, 0x15, 0xad
    };
    uint8_t digest[32];
    zw_sha256((const uint8_t *)"abc", 3, digest);
    CHECK("faucet SHA-256 matches the NIST abc vector", !memcmp(digest, expected, sizeof(digest)));
    uint64_t nonce = 0;
    bool solved = zw_faucet_solve(ZW_FAUCET_TEST_CHALLENGE, ZW_TESTNET_T, 12, NULL, &nonce);
    char proof[96];
    int len = snprintf(proof, sizeof(proof), ZW_FAUCET_TEST_CHALLENGE ":" ZW_TESTNET_T ":%llu",
                       (unsigned long long)nonce);
    zw_sha256((const uint8_t *)proof, (size_t)len, digest);
    CHECK("faucet solver produces a valid 12-bit proof", solved && !digest[0] && digest[1] < 16);
    struct zw_cancel *cancel = zw_cancel_new();
    zw_cancel_fire(cancel);
    CHECK("faucet solver honors cancellation and refuses difficulty above 24",
          cancel && !zw_faucet_solve(ZW_FAUCET_TEST_CHALLENGE, ZW_TESTNET_T, 24, cancel, &nonce) &&
          !zw_faucet_solve(ZW_FAUCET_TEST_CHALLENGE, ZW_TESTNET_T, 25, NULL, &nonce));
    zw_cancel_free(cancel);
}

static void zw_faucet_test_options(void)
{
    struct zw_options opt;
    char err[96];
    char *argv[] = {"z23-wallet", "--faucet=http://74.50.74.102:18080"};
    CHECK("CLI accepts the public faucet URL", zw_args_parse(2, argv, &opt, err, sizeof(err)) &&
          !strcmp(opt.faucet_host, "74.50.74.102") && opt.faucet_port == 18080);
    argv[1] = "--faucet=http://127.0.0.1:18080";
    CHECK("CLI accepts a loopback faucet override", zw_args_parse(2, argv, &opt, err, sizeof(err)) &&
          !strcmp(opt.faucet_host, "127.0.0.1") && opt.faucet_port == 18080);
    static char *const bad[] = {
        "--faucet=https://127.0.0.1:18080", "--faucet=http://localhost\r\nCookie:10",
        "--faucet=http://localhost:10\r\n", "--faucet=http://localhost:0",
        "--faucet=http://localhost:65536", "--faucet=http://localhost:+123",
        "--faucet=http://:80", "--faucet=http://x\t:80", "--faucet=http://x/x:80",
        "--faucet=http://127.0.0.256:80"
    };
    bool rejected = true;
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        argv[1] = bad[i];
        if (zw_args_parse(2, argv, &opt, err, sizeof(err))) rejected = false;
    }
    CHECK("CLI rejects bad faucet schemes, control characters, hosts and ports", rejected);
}

struct zw_faucet_mock {
    platform_socket_t listener;
    pthread_t thread;
    atomic_bool stop;
    unsigned requests, proofs;
    bool clean;
};

static char *zw_faucet_mock_read(platform_socket_t s, char request[1024])
{
    platform_socket_set_receive_timeout(s, 500);
    size_t len = 0;
    while (len < 1023) {
        int n = platform_socket_receive(s, request + len, 1023 - len);
        if (n <= 0) break;
        len += (size_t)n;
        request[len] = 0;
        char *body = strstr(request, "\r\n\r\n");
        if (body) {
            const char *length = strstr(request, "Content-Length:");
            size_t want = length ? strtoul(length + 15, NULL, 10) : 0;
            if (len - (size_t)(body + 4 - request) == want) return body + 4;
        }
    }
    return NULL;
}

static bool zw_faucet_mock_proof(const char *body, bool zero_bits)
{
    struct json_value v = {0};
    bool parsed = json_read(&v, body, strlen(body));
    const char *addr = json_get_str(json_get(&v, "address"));
    const char *challenge = json_get_str(json_get(&v, "challenge"));
    const struct json_value *nonce = json_get(&v, "pow_nonce");
    bool ok = parsed && addr && !strcmp(addr, ZW_TESTNET_T);
    if (zero_bits) ok = ok && json_size(&v) == 1;
    else if (ok && challenge && !strcmp(challenge, ZW_FAUCET_TEST_CHALLENGE) &&
             nonce && nonce->type == JSON_INT && nonce->val.i >= 0) {
        char proof[96];
        int len = snprintf(proof, sizeof(proof), "%s:%s:%lld", challenge, addr, (long long)nonce->val.i);
        uint8_t digest[32];
        zw_sha256((const uint8_t *)proof, (size_t)len, digest);
        ok = !digest[0];
    } else ok = false;
    json_free(&v);
    return ok;
}

static void zw_faucet_mock_serve(struct zw_faucet_mock *mock, platform_socket_t s)
{
    static const int statuses[] = {200, 200, 200, 429, 410, 200, 200, 200};
    static const char *const replies[] = {
        "{\"ok\":true,\"challenge\":\"" ZW_FAUCET_TEST_CHALLENGE "\",\"pow_bits\":8}",
        "{\"ok\":true,\"txid\":\"abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789\"}",
        "{\"ok\":true,\"challenge\":\"" ZW_FAUCET_TEST_CHALLENGE "\",\"pow_bits\":8}",
        "{\"ok\":false,\"error\":\"Drip rate limit reached.\\nTry again later.\"}",
        "{\"ok\":false,\"error\":\"Expired\"}",
        "{\"ok\":true,\"challenge\":\"" ZW_FAUCET_TEST_CHALLENGE "\",\"pow_bits\":25}",
        "{\"ok\":true,\"challenge\":\"" ZW_FAUCET_TEST_CHALLENGE "\",\"pow_bits\":0}",
        "{\"ok\":true}"
    };
    size_t step = mock->requests++;
    char request[1024];
    char *body = zw_faucet_mock_read(s, request);
    if (!body || step > sizeof(statuses) / sizeof(statuses[0])) { mock->clean = false; return; }
    bool post = step == 1 || step == 3 || step == 7;
    mock->clean &= starts(request, post ? "POST /drip HTTP/1.1\r\n" : "GET /challenge HTTP/1.1\r\n") &&
                   !strstr(request, "Authorization:") && !strstr(request, "Cookie:") && !strstr(request, COOKIE);
    if (step == sizeof(statuses) / sizeof(statuses[0])) {
        char oversized[16385];
        memset(oversized, ' ', sizeof(oversized));
        (void)platform_socket_send_all(s, oversized, sizeof(oversized));
        return;
    }
    if (post && zw_faucet_mock_proof(body, step == 7)) mock->proofs++;
    char response[384];
    int written = snprintf(response, sizeof(response),
                           "HTTP/1.1 %d Fixture\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n%s",
                           statuses[step], strlen(replies[step]), replies[step]);
    (void)platform_socket_send_all(s, response, (size_t)written);
}

static void *zw_faucet_mock_main(void *arg)
{
    struct zw_faucet_mock *mock = arg;
    while (!atomic_load(&mock->stop)) {
        if (platform_socket_wait_readable(mock->listener, 50) <= 0) continue;
        struct sockaddr_in peer;
        size_t len = sizeof(peer);
        platform_socket_t s = platform_socket_accept(mock->listener, (struct sockaddr *)&peer, &len);
        if (s != PLATFORM_SOCKET_INVALID) {
            zw_faucet_mock_serve(mock, s);
            platform_socket_close(s);
        }
    }
    return NULL;
}

static bool zw_faucet_mock_start(struct zw_faucet_mock *mock, uint16_t *port)
{
    atomic_init(&mock->stop, false);
    mock->clean = true;
    mock->listener = platform_socket_open(AF_INET, SOCK_STREAM, 0, true, false);
    if (mock->listener == PLATFORM_SOCKET_INVALID) return false;
    struct sockaddr_in addr = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    socklen_t len = sizeof(addr);
    if (!platform_socket_bind(mock->listener, (const struct sockaddr *)&addr, sizeof(addr)) &&
        !platform_socket_listen(mock->listener, 4) &&
        !getsockname(mock->listener, (struct sockaddr *)&addr, &len) &&
        !pthread_create(&mock->thread, NULL, zw_faucet_mock_main, mock)) {
        *port = ntohs(addr.sin_port);
        return true;
    }
    platform_socket_close(mock->listener);
    return false;
}

static bool zw_faucet_test_click(struct app *a, const char *message)
{
    if (!chooser_click(a, "h_faucet")) return false;
    const char *initial = gui_ui_get(a->ui, "home.faucet_status");
    bool pending = initial && !strcmp(initial, "Requesting test ZCT…") &&
                   a->model.faucet_pending && !chooser_click(a, "h_faucet");
    settle(a);
    const char *shown = gui_ui_get(a->ui, "home.faucet_status");
    return pending && !a->model.faucet_pending && shown && !strcmp(shown, message);
}

static void zw_testnet_banner_test(struct app *a)
{
    int bn = gui_tree_find(a->tree, "testnet_banner_text");
    int sw = gui_tree_find(a->tree, "testnet_switch");
    int sub = gui_tree_find(a->tree, "nav_brand_sub");
    int tog = gui_tree_find(a->tree, "nav_net_toggle");
    bool shown = bn >= 0 && sw >= 0 && sub >= 0 && tog >= 0 &&
                 strstr(gui_tree_text(a->tree, &a->tree->nodes[bn]), "ZCT") != NULL &&
                 strstr(gui_tree_text(a->tree, &a->tree->nodes[bn]), "NO real value") != NULL &&
                 !strcmp(gui_tree_text(a->tree, &a->tree->nodes[sw]), "Back to Mainnet") &&
                 !strcmp(gui_tree_text(a->tree, &a->tree->nodes[tog]), "Back to Mainnet") &&
                 strstr(gui_tree_text(a->tree, &a->tree->nodes[sub]), "TESTNET") != NULL;
    CHECK("public testnet displays the amber ZCT warning banner, 1-click Back to Mainnet, and rail badge", shown);
}

static void zw_faucet_test_requests(struct app *a, struct node *n)
{
    zw_testnet_banner_test(a);
    int at = gui_tree_find(a->tree, "h_faucet");
    CHECK("Home shows Get test ZCT when connected to public testnet",
          zw_faucet_visible(&a->model) && at >= 0 &&
          !strcmp(gui_tree_text(a->tree, &a->tree->nodes[at]), "Get test ZCT"));
    unsigned balance_reads = zw_mock_calls(n->mock, "listunspent");
    CHECK("one click issues an address and shows faucet success with a txid prefix",
          zw_faucet_test_click(a, "Faucet sent test ZCT! Txid abcdef01") &&
          zw_mock_calls(n->mock, "getnewaddress") == 1);
    CHECK("faucet success refreshes the balance immediately", zw_mock_calls(n->mock, "listunspent") > balance_reads);
    write_file(n->dir, "listunspent.json", "[{\"address\":\"" ZW_TESTNET_T "\",\"amount\":1,\"confirmations\":1}]");
    enqueue(a, ZW_Q_BALANCES);
    settle(a);
    CHECK("faucet shows a sanitized 429 response and reuses the loaded address",
          zw_faucet_test_click(a, "Drip rate limit reached. Try again later.") &&
          zw_mock_calls(n->mock, "getnewaddress") == 1);
    CHECK("faucet shows the 410 expiry message",
          zw_faucet_test_click(a, "The 30-day testnet faucet has expired."));
    CHECK("faucet rejects a challenge above 24 bits before sending a drip",
          zw_faucet_test_click(a, "Faucet PoW difficulty too high"));
    CHECK("faucet also supports zero difficulty", zw_faucet_test_click(a, "Faucet sent test ZCT! Confirming soon."));
    CHECK("faucet rejects a reply larger than 16 KiB", zw_faucet_test_click(a, "Faucet request failed."));
}

static void zw_faucet_test_visibility(struct app *a)
{
    a->model.testnet = false;
    a->model_dirty = true;
    render(a);
    CHECK("Home hides the faucet on mainnet", gui_tree_find(a->tree, "h_faucet") < 0);
    a->model.testnet = true;
    a->model.conn = ZW_CONN_NOT_FOUND;
    CHECK("offline testnet has no faucet", !zw_faucet_visible(&a->model));
    a->model.conn = ZW_CONN_ONLINE;
    snprintf(a->model.chain.chain, sizeof(a->model.chain.chain), "ironwood");
    bool hidden = !zw_faucet_visible(&a->model);
    snprintf(a->model.chain.chain, sizeof(a->model.chain.chain), "ironwood-rel2");
    a->model.chain.application_held = true;
    bool held_hidden = !zw_faucet_visible(&a->model);
    a->model.chain.application_held = false;
    CHECK("historical Ironwood and held release2 hide the faucet, active ironwood-rel2 shows it",
          hidden && held_hidden && zw_faucet_visible(&a->model));
    a->model.regtest = true;
    snprintf(a->model.chain.chain, sizeof(a->model.chain.chain), "regtest");
    CHECK("a connected regtest wallet can use a configured faucet", zw_faucet_visible(&a->model));
}

static void zw_faucet_test_home(void)
{
    struct app a = {0};
    struct node n;
    bool ready = legacy_start(&n, NULL, "faucet",
                              "rpcuser=fixtureuser\nrpcpassword=faucetNodeFixturePass\ntestnet=1\n",
                              "fixtureuser:faucetNodeFixturePass");
    struct zw_faucet_mock mock = {0};
    bool serving = ready && zw_faucet_mock_start(&mock, &n.opt.faucet_port);
    CHECK("faucet and node fixtures start", serving);
    if (serving) {
        snprintf(n.opt.faucet_host, sizeof(n.opt.faucet_host), "localhost");
        write_file(n.dir, "getblockchaininfo.json", "{\"chain\":\"test\",\"blocks\":50,\"headers\":50}");
        write_file(n.dir, "getnetworkinfo.json", "{\"connections\":1}");
        write_file(n.dir, "getinfo.json", "{\"testnet\":true}");
        write_file(n.dir, "getnewaddress.json", "\"" ZW_TESTNET_T "\"");
        write_file(n.dir, "z_listunspent.json", "[]");
        write_file(n.dir, "listunspent.json", "[]");
        write_file(n.dir, "getwalletsummary.json", "{\"private\":\"0\",\"transparent\":\"0\",\"total\":\"0\"}");
        if (app_case_connect(&a, &n)) {
            enqueue(&a, ZW_Q_CHAIN);
            settle(&a);
            zw_faucet_test_requests(&a, &n);
            zw_faucet_test_visibility(&a);
        } else CHECK("faucet Home fixture connects", false);
        atomic_store(&mock.stop, true);
        pthread_join(mock.thread, NULL);
        platform_socket_close(mock.listener);
        CHECK("faucet received the expected GET and POST sequence, three valid drips and no credentials",
              mock.clean && mock.requests == 9 && mock.proofs == 3);
    }
    app_case_down(&a, &n);
}

#define SSE_HEADERS "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n\r\n"
#define SSE_WARM "id: 1\nevent: status\ndata: {\"serving\":false,\"phase\":\"Loading block index\",\"progress_pct\":65}\n\n"
#define SSE_READY "id: 2\nevent: status\ndata: {\"serving\":true,\"phase\":\"ready\",\"progress_pct\":100}\n\n"
#define SSE_CHAIN "id: 3\nevent: chain\ndata: {\"chain\":\"regtest\",\"blocks\":12,\"headers\":15," \
                  "\"best_time\":1700000000,\"ibd\":true,\"peers\":2,\"solps\":21.5,\"difficulty\":0.5}\n\n"
#define SSE_HEX "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
#define SSE_WALLET "id: 4\nevent: wallet\ndata: {\"private_zat\":408,\"transparent_zat\":29,\"pending_zat\":5," \
                   "\"tx_count\":3,\"locked\":true,\"scanned_height\":11,\"phrase_avail\":true,\"phrase_fp\":\"" SSE_HEX "\"}\n\n"
#define SSE_TX "id: 5\nevent: tx\ndata: {\"txid\":\"" SSE_HEX "\",\"height\":12,\"delta_zat\":5," \
               "\"confs\":1,\"shielded\":true}\n\n"

static void test_sse_warm_parse(struct zw_sse_parser *p, struct zw_sse_batch *b)
{
    const char warm[] = SSE_HEADERS ": keepalive\n\n" SSE_WARM;
    bool ok = true;
    for (size_t i = 0; i < sizeof(warm) - 1; i++) ok &= zw_sse_feed(p, b, warm + i, 1);
    CHECK("SSE split status and keepalive", ok && b->events == ZW_SSE_STATUS && !b->serving &&
          b->percent == 65 && !strcmp(b->phase, "Loading block index") && p->last_id == 1);
}

static void test_sse_delta_parse(struct zw_sse_parser *p, struct zw_sse_batch *b)
{
    b->events = 0;
    const char deltas[] = SSE_READY SSE_CHAIN SSE_WALLET SSE_TX "id: 6\nevent: wallet\ndata: {broken\n\n";
    CHECK("SSE coalesces ready, chain, wallet and tx across multiple frames",
          zw_sse_feed(p, b, deltas, sizeof(deltas) - 1) && b->events == 15 && p->last_id == 5 &&
          b->serving && b->percent == 100 && b->chain.blocks == 12 && b->chain.headers == 15 &&
          b->chain.tiptime == 1700000000 && b->chain.ibd && b->peers == 2 && b->solps == 21.5 && b->difficulty == 0.5);
}

static void test_sse_parser(void)
{
    struct zw_sse_parser p = {0};
    struct zw_sse_batch b = {0};
    test_sse_warm_parse(&p, &b);
    test_sse_delta_parse(&p, &b);
    CHECK("SSE preserves zatoshis, scan and phrase metadata past malformed JSON",
          b.wallet.private_reported == 408 && b.wallet.publicf == 29 && b.wallet.pending == 5 &&
          b.wallet.scanned == 11 && b.wallet.locked && b.tx_count == 3 && b.phrase_avail &&
          !strcmp(b.fingerprint, SSE_HEX));
    p = (struct zw_sse_parser){0};
    const char busy[] = "HTTP/1.1 503 Service Unavailable\r\n\r\n";
    CHECK("SSE rejects a 503 handshake", !zw_sse_feed(&p, &b, busy, sizeof(busy) - 1) && !p.headers_done);
    const struct zw_options legacy = {.profile = ZW_PROFILE_ZCLASSICD, .datadir = TMP "/legacy"};
    struct zw_sse *disabled = zw_sse_start(NULL, &legacy);
    CHECK("SSE leaves explicit zclassicd sessions on RPC", disabled == NULL);
    zw_sse_stop(disabled);
}

static platform_socket_t sse_accept(platform_socket_t listener)
{
    test_sse_addr remote;
    size_t size = sizeof(remote);
    return platform_socket_wait_readable(listener, 3000) > 0 ?
           platform_socket_accept(listener, (struct sockaddr *)&remote, &size) : PLATFORM_SOCKET_INVALID;
}

static bool sse_request_is(platform_socket_t peer, const char *expected)
{
    if (peer == PLATFORM_SOCKET_INVALID) return false;
    char request[160] = "";
    size_t used = 0;
    uint64_t until = zw_monotonic_ms() + 500;
    while (used < sizeof(request) - 1 && zw_monotonic_ms() < until) {
        if (platform_socket_wait_readable(peer, 25) <= 0) continue;
        int n = platform_socket_receive(peer, request + used, sizeof(request) - used - 1);
        if (n <= 0) return false;
        used += (size_t)n;
        request[used] = 0;
        if (strstr(request, "\r\n\r\n")) return !strcmp(request, expected);
    }
    return false;
}

static unsigned sse_await(struct zw_sse *s, struct zw_model *m, unsigned events)
{
    unsigned seen = 0, refresh = 0;
    uint64_t until = zw_monotonic_ms() + 250;
    do {
        struct zw_sse_batch b = {0};
        zw_sse_take(s, &b);
        seen |= b.events;
        refresh |= zw_model_sse(m, &b);
        if ((seen & events) == events) return refresh | seen << 8;
        platform_sleep_ms(1); /* real-clock: await the local socket worker. */
    } while (zw_monotonic_ms() < until);
    return 0;
}

static void sse_stream_test(struct zw_sse *s, platform_socket_t listener)
{
    const char get[] = "GET /api/v1/events HTTP/1.1\r\nHost: localhost\r\nAccept: text/event-stream\r\n";
    char expected[160];
    platform_socket_t peer = sse_accept(listener);
    snprintf(expected, sizeof(expected), "%s\r\n", get);
    bool request = sse_request_is(peer, expected);
    CHECK("SSE local AF_UNIX GET has Host and no Cookie or Authorization", request);
    if (!request) {
        if (peer != PLATFORM_SOCKET_INVALID) platform_socket_close(peer);
        return;
    }
    struct zw_model m;
    zw_model_init(&m, ZW_PROFILE_Z23);
    const char warm[] = SSE_HEADERS SSE_WARM;
    int sent = platform_socket_send(peer, warm, sizeof(warm) - 1);
    unsigned status = sse_await(s, &m, ZW_SSE_STATUS);
    char label[256];
    zw_connect_text(&m, label, sizeof(label));
    CHECK("SSE shows live boot progress in the model within 250 ms",
          sent == (int)sizeof(warm) - 1 && status && zw_sse_connected(s) &&
          zw_display_connection(&m) == ZW_CONN_WARMING &&
          !strcmp(label, "Starting Z23: Loading block index (65%)"));
    const char live[] = SSE_READY SSE_CHAIN SSE_WALLET SSE_TX;
    sent = platform_socket_send(peer, live, sizeof(live) - 1);
    unsigned refresh = sse_await(s, &m, 15);
    CHECK("SSE pushes model updates and all refresh triggers within 250 ms",
          sent == (int)sizeof(live) - 1 && (refresh & 15) == 15 && m.sse_serving &&
          m.chain.blocks == 12 && m.chain.headers == 15 && m.sse_peers == 2 &&
          m.wallet.private_reported == 408 && m.wallet.total == 437 && m.wallet.locked);
    platform_socket_close(peer);
    zw_model_free(&m);
}

static void test_sse_socket(void)
{
    char dir[80];
    snprintf(dir, sizeof(dir), TMP "/sse-%llu", (unsigned long long)zw_monotonic_ms());
    mkdirs(dir);
    test_sse_addr addr = {.sun_family = AF_UNIX};
    snprintf(addr.sun_path, sizeof(addr.sun_path), "%s/api.sock", dir);
    struct zw_sse *s = zw_sse_start(NULL, NULL);
    CHECK("SSE starts with no connected socket", s && !zw_sse_connected(s));
    if (!s) return;
    zw_sse_set_datadir(s, dir);
    platform_sleep_ms(100); /* real-clock: let the worker try the absent socket. */
    struct zw_sse_batch b = {0};
    zw_sse_take(s, &b);
    CHECK("SSE silently falls back when api.sock is absent", !b.events && !zw_sse_connected(s));
    platform_socket_t listener = platform_socket_open(AF_UNIX, SOCK_STREAM, 0, true, false);
    bool bound = listener != PLATFORM_SOCKET_INVALID &&
        !platform_socket_bind(listener, (const struct sockaddr *)&addr, sizeof(addr));
    bool ready = bound && !platform_socket_listen(listener, 2);
    CHECK("SSE AF_UNIX fixture listens", ready);
    if (ready) sse_stream_test(s, listener);
    platform_socket_t peer = ready ? sse_accept(listener) : PLATFORM_SOCKET_INVALID;
    CHECK("SSE reconnect resumes with the last dispatched event ID",
          sse_request_is(peer, "GET /api/v1/events HTTP/1.1\r\nHost: localhost\r\n"
                               "Accept: text/event-stream\r\nLast-Event-ID: 5\r\n\r\n"));
    if (peer != PLATFORM_SOCKET_INVALID) (void)platform_socket_send(peer, SSE_HEADERS, sizeof(SSE_HEADERS) - 1);
    uint64_t start = zw_monotonic_ms();
    zw_sse_stop(s);
    CHECK("SSE stops a live connection and joins within 250 ms", zw_monotonic_ms() - start < 250);
    if (peer != PLATFORM_SOCKET_INVALID) {
        char byte;
        CHECK("SSE shutdown closes the active socket",
              platform_socket_wait_readable(peer, 250) > 0 && platform_socket_receive(peer, &byte, 1) == 0);
        platform_socket_close(peer);
    }
    if (listener != PLATFORM_SOCKET_INVALID) platform_socket_close(listener);
    if (bound) remove(addr.sun_path);
    rmdir(dir);
}

static void test_live_push_line(void)
{
    struct zw_model m;
    struct gui_tree *t = gui_tree_new();
    struct gui_ui *ui = t ? gui_ui_new(t) : NULL;
    const char *line;
    zw_model_init(&m, ZW_PROFILE_Z23);
    m.conn = ZW_CONN_ONLINE;
    m.have_info = true;
    m.info.connections = 3;
    m.port = 18232;
    if (!ui) {
        CHECK("live push fixture allocates", false);
        gui_tree_free(t);
        zw_model_free(&m);
        return;
    }
    zw_advanced_publish(&m, ui);
    line = gui_ui_get(ui, "adv.p2p");
    CHECK("a quiet node keeps the plain peer line",
          !strcmp(line, "P2P: ON \xC2\xB7 port 8033 \xC2\xB7 3 peers"));
    m.sse_fields = ZW_SSE_STATUS;
    zw_advanced_publish(&m, ui);
    line = gui_ui_get(ui, "adv.p2p");
    CHECK("status push names the live api.sock feed",
          !strcmp(line, "P2P: ON \xC2\xB7 port 8033 \xC2\xB7 3 peers \xC2\xB7 Live push (api.sock)"));
    m.sse_fields = 0;
    zw_advanced_publish(&m, ui);
    line = gui_ui_get(ui, "adv.p2p");
    CHECK("clearing the push feed removes the live mark",
          !strcmp(line, "P2P: ON \xC2\xB7 port 8033 \xC2\xB7 3 peers"));
    m.sse_fields = ZW_SSE_WALLET;
    zw_advanced_publish(&m, ui);
    line = gui_ui_get(ui, "adv.p2p");
    CHECK("a wallet-only event leaves the peer line plain",
          !strcmp(line, "P2P: ON \xC2\xB7 port 8033 \xC2\xB7 3 peers"));
    m.have_info = false;
    m.sse_fields = 0;
    zw_advanced_publish(&m, ui);
    CHECK("no peer data stays blank", !strcmp(gui_ui_get(ui, "adv.p2p"), ""));
    m.sse_fields = ZW_SSE_STATUS | ZW_SSE_CHAIN;
    zw_advanced_publish(&m, ui);
    CHECK("live push stands alone before peer data arrives",
          !strcmp(gui_ui_get(ui, "adv.p2p"), "Live push (api.sock)"));
    m.profile = ZW_PROFILE_ZCLASSICD;
    m.have_info = true;
    m.sse_fields = ZW_SSE_STATUS;
    zw_advanced_publish(&m, ui);
    line = gui_ui_get(ui, "adv.p2p");
    CHECK("a legacy profile keeps the plain peer line",
          !strcmp(line, "P2P: ON \xC2\xB7 port 8033 \xC2\xB7 3 peers"));
    m.profile = ZW_PROFILE_Z23;
    m.have_net = true;
    m.net.connections = 5;
    m.net.inbound = 2;
    m.sse_fields = ZW_SSE_CHAIN;
    zw_advanced_publish(&m, ui);
    line = gui_ui_get(ui, "adv.p2p");
    CHECK("chain push marks the inbound peer line",
          !strcmp(line, "P2P: ON \xC2\xB7 port 8033 \xC2\xB7 5 peers (2 inbound) \xC2\xB7 Live push (api.sock)"));
    gui_ui_free(ui);
    gui_tree_free(t);
    zw_model_free(&m);
}

static bool menu_beside_rail(struct scene *s, enum zw_menu menu, const char *id)
{
    const struct gui_node *rail, *pop;
    s->m.menu = menu;
    scene_render(s, ZW_SCREEN_HOME, 1100, 720, 1.0f);
    rail = node_of(s, "rail");
    pop = node_of(s, id);
    return rail && pop && pop->frame.w > 0 && pop->frame.x >= rail->frame.x + rail->frame.w + 8;
}

static void test_ux15_menus(void)
{
    struct scene s = {0};
    const struct gui_node *pop, *rail, *book;
    model_from(&s.m, "home_synced", "ux15menu", ZW_PROFILE_AUTO);
    CHECK("More opens to the right of the rail", menu_beside_rail(&s, ZW_MENU_MORE, "menu_more_pop"));
    CHECK("File opens to the right of the rail", menu_beside_rail(&s, ZW_MENU_FILE, "menu_file_pop"));
    CHECK("Edit opens to the right of the rail", menu_beside_rail(&s, ZW_MENU_EDIT, "menu_edit_pop"));
    book = node_of(&s, "me_book");
    CHECK("Edit Address book still names menu.book", book && !strcmp(book->action, "menu.book"));
    CHECK("Help opens to the right of the rail", menu_beside_rail(&s, ZW_MENU_HELP, "menu_help_pop"));
    s.m.menu = ZW_MENU_ROW;
    scene_render(&s, ZW_SCREEN_HOME, 1100, 720, 1.0f);
    pop = node_of(&s, "h_balances_pop");
    rail = node_of(&s, "rail");
    CHECK("a balance row menu keeps its table anchor",
          pop && rail && pop->frame.x != rail->frame.x + rail->frame.w + 8);
    scene_free(&s);
}

static const char *book_fixture_addr(struct app *a)
{
    struct zw_bal_row *row;
    if (!a->model.bal) return NULL;
    if (!a->model.bal->n) {
        a->model.bal->n = 1;
        row = &a->model.bal->rows[0];
        zw_copy(row->addr, sizeof(row->addr), SEND_Z0);
        row->zat = 100000000;
        row->kind = ZW_ADDR_SAPLING;
    }
    return a->model.bal->rows[0].addr[0] ? a->model.bal->rows[0].addr : NULL;
}

static bool book_opened(struct app *a)
{
    return chooser_click(a, "nav_book") && a->screen == ZW_SCREEN_HOME &&
           gui_tree_find(a->tree, "book_dialog") >= 0 && gui_tree_find(a->tree, "book.copy.0") >= 0 &&
           gui_tree_find(a->tree, "book.send.0") >= 0;
}

static bool book_copied(struct app *a, const char *addr)
{
    return chooser_click(a, "book.copy.0") && clipboard_is(a, addr) &&
           !strcmp(a->model.msg, "Address copied to clipboard");
}

static bool book_sent(struct app *a, const char *addr)
{
    char got[128] = "";
    if (!chooser_click(a, "book.send.0") || a->screen != ZW_SCREEN_SEND) return false;
    if (gui_tree_find(a->tree, "book_dialog") >= 0) return false;
    if (!gui_ui_input_text(a->ui, "s_addr1", got, sizeof(got)) || strcmp(got, addr)) return false;
    return !strcmp(a->model.send->form.to[0].addr, addr);
}

static void test_ux15_book(void)
{
    struct app a;
    struct node n;
    const char *addr;
    if (!app_case_up(&a, &n, "ux15book")) { CHECK("address book fixture opens", false); return; }
    addr = book_fixture_addr(&a);
    if (!addr) { CHECK("address book fixture has a balance row", false); app_case_down(&a, &n); return; }
    render(&a);
    CHECK("Address book opens from the rail without jumping to Send", book_opened(&a));
    CHECK("Copy puts the full address on the clipboard", book_copied(&a, addr));
    CHECK("Send to fills Recipient 1 and closes the book", book_sent(&a, addr));
    app_case_down(&a, &n);
}

static void test_ux15_book_readonly(void)
{
    struct scene s = {0};
    struct zw_balances *b = calloc(1, sizeof(*b));
    if (!b) { CHECK("address book readonly fixture", false); return; }
    b->n = 1;
    snprintf(b->rows[0].addr, sizeof(b->rows[0].addr), "%s", SEND_Z0);
    b->rows[0].zat = 100000000;
    b->rows[0].kind = ZW_ADDR_SAPLING;
    zw_model_init(&s.m, ZW_PROFILE_RELEASE2);
    s.m.bal = b;
    s.m.menu = ZW_MENU_BOOK;
    scene_render(&s, ZW_SCREEN_HOME, 1100, 720, 1.0f);
    CHECK("Ironwood address book allows both copy and send",
          node_of(&s, "book_dialog") && node_of(&s, "book.copy.0") && node_of(&s, "book.send.0"));
    scene_free(&s);
}

static void test_ux15_connect(void)
{
    struct scene s = {0};
    const struct gui_node *sw, *local, *back;
    zw_model_init(&s.m, ZW_PROFILE_AUTO);
    s.m.menu = ZW_MENU_CONNECTION;
    scene_render(&s, ZW_SCREEN_HOME, 1100, 720, 1.0f);
    sw = node_of(&s, "connection_switch");
    local = node_of(&s, "connection_local");
    CHECK("Ironwood is offered as a secondary testnet action on a normal launch",
          sw && local && sw->style != GS_BUTTON_PRIMARY && local->style == GS_BUTTON_PRIMARY &&
          strstr(gui_tree_text(s.t, sw), "Ironwood Testnet"));
    s.m.connection_choice = ZW_CONNECTION_ALTERNATE;
    scene_render(&s, ZW_SCREEN_HOME, 1100, 720, 1.0f);
    sw = node_of(&s, "connection_switch");
    CHECK("returning from Ironwood is the primary action",
          sw && sw->style == GS_BUTTON_PRIMARY &&
          !strcmp(gui_tree_text(s.t, sw), "Return to launch settings") && !node_of(&s, "connection_return"));
    s.m.menu = ZW_MENU_NONE;
    s.m.requested = ZW_PROFILE_RELEASE2;
    s.m.conn = ZW_CONN_REFUSED;
    s.m.port = 28123;
    s.m.launch_profile = ZW_PROFILE_AUTO;
    scene_render(&s, ZW_SCREEN_HOME, 1100, 720, 1.0f);
    back = node_of(&s, "c_return");
    CHECK("offline Ironwood offers a one-click return to the launch wallet",
          back && back->style == GS_BUTTON_PRIMARY && !strcmp(back->action, "connection.return") &&
          strstr(gui_ui_get(s.ui, "connect.text"), "28123") && node_of(&s, "c_retry"));
    s.m.launch_profile = ZW_PROFILE_RELEASE2;
    scene_render(&s, ZW_SCREEN_HOME, 1100, 720, 1.0f);
    back = node_of(&s, "c_return");
    CHECK("an Ironwood launch returns through automatic node discovery",
          back && !strcmp(back->action, "connection.switch"));
    scene_free(&s);
}

static void test_ux15(void)
{
    test_ux15_menus();
    test_ux15_book();
    test_ux15_book_readonly();
    test_ux15_connect();
}

int test_z23wallet(void)
{
    printf("\n=== z23wallet ===\n");
    g_fail = 0;
    test_sse_parser();
    test_sse_socket();
    test_http_warmup();
    zw_faucet_test_units();
    zw_faucet_test_options();
    test_ironwood_connection_banners();
    test_reported_network_banner();
    test_receive_refuses();
    test_receive_qr();
    test_receive_reconnect_ownership();
    test_receive_unfunded();
    test_receive_inventory();
    test_create_owner_mode();
    test_receive_create();
    test_z23_receive();
    test_receive_network_switch();
    test_receive_screen();
    test_receive_greenback();
    test_locked_transparent_receive();
    test_bench_host_memory();
    test_amount();
    test_age_and_version();
    zw_test_args();
    test_locate_z23();
    zw_testnet_z23_discovery();
    test_locate_conf();
    test_legacy_network_flags();
    test_locate_reasons();
    test_rpc();
    zw_faucet_test_home();
    test_hostile_peers();
    test_worker_shutdown();
    test_worker_coalescing();
    test_node_chart_reads();
    test_node_block_reads();
    CHECK("historical hashrate pixels match the observed time and rate ranges", node_chart_pixels());
    test_activity_refresh_generation();
    test_activity_network_handover();
    test_activity_handover_before_chain();
    test_activity_page_fingerprint();
    test_worker_restart();
    test_watchdog_progress();
    test_watchdog_stuck();
    test_connect_refused_fast();
    test_autoboot();
    test_http_deadline_headless();
    test_hostile_numbers();
    test_model();
    test_model_watchdog();
    test_busy_node();
    test_same_poll();
    test_sync_texts();
    test_worker();
    test_shell();
    test_ux15();
    test_names_rail();
    test_native_tokens();
    test_beta15_tokens();
    test_wallet_balance_reports();
    test_home_synced();
    test_reported_coin_units();
    test_ironwood_application_status();
    test_release2_home();
    test_home_states();
    test_home_no_node();
    test_home_layout();
    test_home_row_menu();
    test_wallet_shortcuts();
    test_status_refresh_menu();
    test_submitted_status_menu();
    test_local_switch();
    test_goldens();
    test_view_cache();
    test_app_review_handover();
    test_receive_reconnect();
    test_app_activity_refresh();
    test_app_home_handover();
    test_payment_link_actions();
    test_receive_payment_request();
    test_connection_chooser();
    zw_testnet_chooser();
    test_fee_menu();
    zw_backup_test_beta15();
    zw_backup_test_native();
    test_native_lock_posture();
    test_wallet_lock_dialog();
    test_node_line_send_wording();
    test_ironwood_addr_kind();
    test_live_push_line();
    return g_fail;
}
