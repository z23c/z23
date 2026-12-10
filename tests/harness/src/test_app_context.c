/* Copyright 2026 Rhett Creighton - Apache License 2.0 */

#include "test/test_core.h"

#include "config/boot.h"
#include "config/boot_internal.h"   /* boot_profile_has_explorer: -noexplorer/-profile=light gate */
#include "config/args.h"
#include "jobs/address_index.h"
#include "jobs/txindex_projection.h"
#include "json/json.h"
#include "services/address_index_service.h"
#include "services/txindex_projection_service.h"
#include "config/command_catalog.h"
#include "command/cli_render.h"
#include "controllers/observation_site_controller.h"
#include "net/addrman.h"
#include "net/connman.h"
#include "net/netbase.h"
#include "net/nat.h"
#include "net/rom_fetch.h"
#include "net/file_service.h"
#include "config/boot_bundle_fetch.h"
#include "net/onion_service.h"
#include "net/onion_v3_address.h"
#include "rpc/legacy_rpc_client.h"
#include "services/mesh_observation.h"
#include "platform/environment_compat.h"
#include "util/util.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define APPCTX_CHECK(name, expr) do {                                  \
    printf("app_context: %s... ", (name));                            \
    if (expr) printf("OK\n");                                         \
    else { printf("FAIL\n"); failures++; }                            \
} while (0)


/* ── Tor admission policy ────────────────────────────────────────────
 *
 * This test binary links whichever Tor the build chose, so it can never
 * answer for both build identities by asking. It does not have to:
 * app_tor_policy_refusal_code() takes `real_tor_linked` as a PARAMETER (the
 * production caller in args.c injects app_tor_real_build_linked()), so both
 * branches are exercised here without relinking anything.
 *
 * Every expectation below is written against the APP_TOR_REFUSE_* macros, so
 * this test and the refusal site assert the same literal code string and
 * neither can drift from the other silently. */
static void tor_ctx(struct app_context *ctx, enum zcl_operator_lane lane)
{
    app_context_defaults(ctx);
    ctx->operator_lane = lane;
}

static bool tor_code_is(const char *got, const char *want)
{
    return got != NULL && strcmp(got, want) == 0;
}

/* (a) A stub-stamped binary refuses every way of asking for an onion.
 * Each ask is checked on its own, because one arm covering for another
 * is exactly how a flag stops being policed. */
static int tor_policy_stub_asks_refused(void)
{
    int failures = 0;
    struct app_context ctx;
    bool ok = true;

    tor_ctx(&ctx, ZCL_OPERATOR_LANE_DEV);
    ctx.tor = true;
    ok = ok && tor_code_is(app_tor_policy_refusal_code(&ctx, false),
                           APP_TOR_REFUSE_STUB_BUILD_ASKED_FOR_TOR);

    tor_ctx(&ctx, ZCL_OPERATOR_LANE_DEV);
    ctx.onion_persist = true;
    ok = ok && tor_code_is(app_tor_policy_refusal_code(&ctx, false),
                           APP_TOR_REFUSE_STUB_BUILD_ASKED_FOR_TOR);

    tor_ctx(&ctx, ZCL_OPERATOR_LANE_DEV);
    ctx.onion_rotate = true;
    ok = ok && tor_code_is(app_tor_policy_refusal_code(&ctx, false),
                           APP_TOR_REFUSE_STUB_BUILD_ASKED_FOR_TOR);

    tor_ctx(&ctx, ZCL_OPERATOR_LANE_DEV);
    ctx.runtime_profile = ZCL_RUNTIME_ONION_NODE;
    ok = ok && tor_code_is(app_tor_policy_refusal_code(&ctx, false),
                           APP_TOR_REFUSE_STUB_BUILD_ASKED_FOR_TOR);

    APPCTX_CHECK("stub build refuses -tor, -onion-persist, "
                 "-onion-rotate and -profile=onion-node", ok);
    return failures;
}

/* The same argv on a real-Tor build is admissible: the refusal is about
 * what the binary CAN do, not about disliking the flags. A test that
 * only proved the refusal would pass just as well against a function
 * that refused everything. */
static int tor_policy_real_asks_admitted(void)
{
    int failures = 0;
    struct app_context ctx;
    bool ok = true;

    tor_ctx(&ctx, ZCL_OPERATOR_LANE_CANONICAL);
    ctx.tor = true;
    ctx.onion_persist = true;
    ok = ok && app_tor_policy_refusal_code(&ctx, true) == NULL;

    tor_ctx(&ctx, ZCL_OPERATOR_LANE_CANONICAL);
    ctx.runtime_profile = ZCL_RUNTIME_ONION_NODE;
    ok = ok && app_tor_policy_refusal_code(&ctx, true) == NULL;

    /* And a stub build that asks for NOTHING still boots — the refusal
     * is triggered by the ask, not by the build identity alone. */
    tor_ctx(&ctx, ZCL_OPERATOR_LANE_DEV);
    ok = ok && app_tor_policy_refusal_code(&ctx, false) == NULL;

    APPCTX_CHECK("a real-Tor build admits every onion ask, and a stub "
                 "build that asks for nothing still boots", ok);
    return failures;
}

/* (b) The dev escape is refused on every lane that serves the network,
 * and admitted on the lanes it exists for. */
static int tor_policy_escape_on_lanes(void)
{
    int failures = 0;
    struct app_context ctx;
    bool ok = true;
    const enum zcl_operator_lane serving[] = {
        ZCL_OPERATOR_LANE_CANONICAL,
        ZCL_OPERATOR_LANE_SOAK,
        ZCL_OPERATOR_LANE_STANDBY,
    };
    const enum zcl_operator_lane offline[] = {
        ZCL_OPERATOR_LANE_DEV,
        ZCL_OPERATOR_LANE_TEST,
        ZCL_OPERATOR_LANE_COPY,
        ZCL_OPERATOR_LANE_UNKNOWN,
    };

    for (size_t i = 0; i < sizeof(serving) / sizeof(serving[0]); i++) {
        /* Refused on a real-Tor build AND on a stub build: the escape is
         * about who may weaken the rule, not about which rule. */
        tor_ctx(&ctx, serving[i]);
        ctx.allow_tor_stub_dev = true;
        ok = ok && tor_code_is(app_tor_policy_refusal_code(&ctx, false),
                               APP_TOR_REFUSE_STUB_ESCAPE_ON_SERVING_LANE);
        ok = ok && tor_code_is(app_tor_policy_refusal_code(&ctx, true),
                               APP_TOR_REFUSE_STUB_ESCAPE_ON_SERVING_LANE);

        /* The escape must not buy a serving lane past the stub-build
         * refusal either — it is still the escape that is refused. */
        ctx.tor = true;
        ok = ok && tor_code_is(app_tor_policy_refusal_code(&ctx, false),
                               APP_TOR_REFUSE_STUB_ESCAPE_ON_SERVING_LANE);
    }

    for (size_t i = 0; i < sizeof(offline) / sizeof(offline[0]); i++) {
        tor_ctx(&ctx, offline[i]);
        ctx.allow_tor_stub_dev = true;
        ctx.tor = true;
        ok = ok && app_tor_policy_refusal_code(&ctx, false) == NULL;
    }

    APPCTX_CHECK("-allow-tor-stub-dev is refused on canonical, soak and "
                 "standby and admitted on dev/test/copy", ok);
    return failures;
}

/* (c) -no-tor is refused on every lane that serves the network. */
static int tor_policy_no_tor_on_lanes(void)
{
    int failures = 0;
    struct app_context ctx;
    bool ok = true;
    const enum zcl_operator_lane serving[] = {
        ZCL_OPERATOR_LANE_CANONICAL,
        ZCL_OPERATOR_LANE_SOAK,
        ZCL_OPERATOR_LANE_STANDBY,
    };
    const enum zcl_operator_lane offline[] = {
        ZCL_OPERATOR_LANE_DEV,
        ZCL_OPERATOR_LANE_TEST,
        ZCL_OPERATOR_LANE_COPY,
        ZCL_OPERATOR_LANE_UNKNOWN,
    };

    for (size_t i = 0; i < sizeof(serving) / sizeof(serving[0]); i++) {
        tor_ctx(&ctx, serving[i]);
        ctx.no_tor = true;
        ok = ok && tor_code_is(app_tor_policy_refusal_code(&ctx, true),
                               APP_TOR_REFUSE_DISABLE_ON_SERVING_LANE);
        ok = ok && tor_code_is(app_tor_policy_refusal_code(&ctx, false),
                               APP_TOR_REFUSE_DISABLE_ON_SERVING_LANE);
    }

    for (size_t i = 0; i < sizeof(offline) / sizeof(offline[0]); i++) {
        tor_ctx(&ctx, offline[i]);
        ctx.no_tor = true;
        ok = ok && app_tor_policy_refusal_code(&ctx, true) == NULL;
    }

    APPCTX_CHECK("-no-tor is refused on canonical, soak and standby and "
                 "admitted on dev/test/copy", ok);
    return failures;
}

static int tor_policy_serving_lanes_exact(void)
{
    int failures = 0;

    APPCTX_CHECK("the network-serving lanes are exactly canonical, soak and "
                 "standby",
                 app_operator_lane_serves_network(
                     ZCL_OPERATOR_LANE_CANONICAL) &&
                 app_operator_lane_serves_network(ZCL_OPERATOR_LANE_SOAK) &&
                 app_operator_lane_serves_network(ZCL_OPERATOR_LANE_STANDBY) &&
                 !app_operator_lane_serves_network(ZCL_OPERATOR_LANE_DEV) &&
                 !app_operator_lane_serves_network(ZCL_OPERATOR_LANE_TEST) &&
                 !app_operator_lane_serves_network(ZCL_OPERATOR_LANE_COPY) &&
                 !app_operator_lane_serves_network(
                     ZCL_OPERATOR_LANE_UNKNOWN));
    return failures;
}

static int tor_policy_start_and_null(void)
{
    int failures = 0;

    /* Tor is ON by default on a real build, OFF only for -no-tor, and never
     * claimed by a stub build. */
    APPCTX_CHECK("Tor starts by default on a real build and never on a stub "
                 "build",
                 app_tor_should_start(true, false) &&
                 !app_tor_should_start(true, true) &&
                 !app_tor_should_start(false, false) &&
                 !app_tor_should_start(false, true));

    /* A NULL context must not be read as "nothing was asked for" by
     * accident; it is simply not a refusal this function can decide. */
    APPCTX_CHECK("a NULL context yields no refusal code",
                 app_tor_policy_refusal_code(NULL, false) == NULL &&
                 app_tor_policy_refusal_code(NULL, true) == NULL);

    /* app_tor_real_build_linked() reads a link-time fact, so this binary can
     * only observe its OWN answer — but that answer must be stable, not a
     * function of when it is called. */
    APPCTX_CHECK("the linked-Tor fact is stable within a process",
                 app_tor_real_build_linked() == app_tor_real_build_linked());
    return failures;
}

static int test_app_context_tor_policy(void)
{
    int failures = 0;

    failures += tor_policy_stub_asks_refused();
    failures += tor_policy_real_asks_admitted();
    failures += tor_policy_escape_on_lanes();
    failures += tor_policy_no_tor_on_lanes();
    failures += tor_policy_serving_lanes_exact();
    failures += tor_policy_start_and_null();
    return failures;
}
static int test_nonmainnet_legacy_import_default(void)
{
    int failures = 0;
    bool show_metrics = false;
    struct app_context ctx;
    char *main_argv[] = { "z23" };
    char *regtest_argv[] = { "z23", "-regtest" };
    char *testnet_argv[] = { "z23", "-testnet" };

    app_context_defaults(&ctx);
    bool mainnet = args_parse_node_options(1, main_argv, &ctx,
                                           &show_metrics) == -1 &&
                   !ctx.no_legacy_auto_import;
    app_context_defaults(&ctx);
    bool regtest = args_parse_node_options(2, regtest_argv, &ctx,
                                           &show_metrics) == -1 &&
                   ctx.no_legacy_auto_import;
    app_context_defaults(&ctx);
    bool testnet = args_parse_node_options(2, testnet_argv, &ctx,
                                           &show_metrics) == -1 &&
                   ctx.no_legacy_auto_import;

    APPCTX_CHECK("non-mainnet modes refuse automatic mainnet legacy import",
                 mainnet && regtest && testnet);
    return failures;
}

static bool selector_case(char **argv, int argc, int expected_rc, bool testnet, bool regtest)
{
    struct app_context ctx;
    bool metrics = false;
    ParseParameters(argc, (const char *const *)argv);
    app_context_defaults(&ctx);
    int rc = args_parse_node_options(argc, argv, &ctx, &metrics);
    return rc == expected_rc && (rc != -1 || (ctx.testnet == testnet && ctx.regtest == regtest &&
        GetBoolArg("-testnet", false) == testnet && GetBoolArg("-regtest", false) == regtest));
}

static bool selector_config_case(char **argv, int argc, const char *content,
                                 int expected_rc, bool testnet, bool regtest)
{
    char dir[256], path[320];
    test_make_tmpdir(dir, sizeof(dir), "app_context", "network_config");
    snprintf(path, sizeof(path), "%s/z23.conf", dir);
    FILE *f = fopen(path, "w");
    if (!f) { test_cleanup_tmpdir(dir); return false; }
    bool wrote = fputs(content, f) >= 0;
    if (fclose(f)) wrote = false;
    ParseParameters(argc, (const char *const *)argv);
    bool read_ok = wrote && ReadConfigFile(path) >= 0;
    struct app_context ctx;
    bool metrics = false;
    app_context_defaults(&ctx);
    int rc = args_parse_node_options(argc, argv, &ctx, &metrics);
    (void)unlink(path);
    test_cleanup_tmpdir(dir);
    return read_ok && rc == expected_rc &&
        (rc != -1 || (ctx.testnet == testnet && ctx.regtest == regtest &&
         GetBoolArg("-testnet", false) == testnet && GetBoolArg("-regtest", false) == regtest));
}

static bool selector_full_table(void)
{
    char flags[MAX_ARGS][24];
    char *argv[MAX_ARGS + 2];
    argv[0] = "z23";
    for (int i = 0; i < MAX_ARGS; i++) {
        snprintf(flags[i], sizeof(flags[i]), "-fixture-%d", i);
        argv[i + 1] = flags[i];
    }
    argv[MAX_ARGS + 1] = "-testnet=1";
    return selector_case(argv, MAX_ARGS + 2, 1, false, false);
}

static bool selector_truncated_value(void)
{
    char value[MAX_ARG_LEN + 20];
    memcpy(value, "-regtest=", 9);
    memset(value + 9, '0', sizeof(value) - 11);
    value[sizeof(value) - 2] = '1';
    value[sizeof(value) - 1] = '\0';
    char *argv[] = { "z23", value };
    return selector_case(argv, 2, 1, false, false);
}

static int test_network_selectors(void)
{
    int failures = 0;
    char *test[] = { "z23", "-testnet=1" };
    char *reg[] = { "z23", "-regtest=1" };
    char *off[] = { "z23", "-testnet=0" };
    char *both[] = { "z23", "-testnet", "-regtest" };
    char *bad[] = { "z23", "-regtest=banana" };
    char *long_flag[] = { "z23", "--testnet=1" };
    char *mixed[] = { "z23", "-testnet=1", "-regtest=0" };
    char *last[] = { "z23", "-testnet", "-testnet=0" };
    char *negative[] = { "z23", "-notestnet", "-regtest=1" };
    char *late[] = { "z23", "unexpected", "-regtest=1" };
    char *profile[] = { "z23", "--testnet-profile=fixture" };
    char *late_profile[] = { "z23", "unexpected", "-testnet-profile=fixture" };
    char *clear[] = { "z23" };
    APPCTX_CHECK("network: explicit testnet", selector_case(test, 2, -1, true, false));
    APPCTX_CHECK("network: explicit regtest", selector_case(reg, 2, -1, false, true));
    APPCTX_CHECK("network: explicit false", selector_case(off, 2, -1, false, false));
    APPCTX_CHECK("network: both active refused", selector_case(both, 3, 1, false, false));
    APPCTX_CHECK("network: invalid value refused", selector_case(bad, 2, 1, false, false));
    APPCTX_CHECK("network: double dash", selector_case(long_flag, 2, -1, true, false));
    APPCTX_CHECK("network: false second network", selector_case(mixed, 3, -1, true, false));
    APPCTX_CHECK("network: repeated same key uses last", selector_case(last, 3, -1, false, false));
    APPCTX_CHECK("network: negated alias", selector_case(negative, 3, -1, false, true));
    APPCTX_CHECK("network: late selector refused", selector_case(late, 3, 1, false, false));
    APPCTX_CHECK("network: config selector", selector_config_case(clear, 1, "testnet=1\n", -1, true, false));
    APPCTX_CHECK("network: argv overrides config", selector_config_case(off, 2, "testnet=1\n", -1, false, false));
    APPCTX_CHECK("network: conflicting config refused", selector_config_case(reg, 2, "testnet=1\n", 1, false, false));
    APPCTX_CHECK("network: invalid config refused", selector_config_case(clear, 1, "regtest=bad\n", 1, false, false));
    APPCTX_CHECK("network: unnormalized negative config refused", selector_config_case(clear, 1, "notestnet=0\n", 1, false, false));
    APPCTX_CHECK("network: unsupported profile cannot fall back to mainnet",
                 selector_case(profile, 2, 1, false, false));
    APPCTX_CHECK("network: late unsupported profile refused",
                 selector_case(late_profile, 3, 1, false, false));
    APPCTX_CHECK("network: configured profile cannot fall back to regtest",
                 selector_config_case(reg, 2, "testnet-profile=fixture\n", 1, false, false));
    APPCTX_CHECK("network: double-dash configured profile refused",
                 selector_config_case(clear, 1, "--testnet-profile=fixture\n", 1, false, false));
    APPCTX_CHECK("network: exhausted argument table refused", selector_full_table());
    APPCTX_CHECK("network: truncated selector value refused", selector_truncated_value());
    ParseParameters(1, (const char *const *)clear);
    return failures;
}

/* ── -onlynet=onion / -observation=0 (private review node) ─────────── */
#define ONLYNET_ONION_A \
    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.onion"
#define ONLYNET_ONION_B \
    "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb.onion"

static int onlynet_parse(char **argv, int argc, struct app_context *ctx)
{
    bool show_metrics = false;
    app_context_defaults(ctx);
    return args_parse_node_options(argc, argv, ctx, &show_metrics);
}

static int test_onlynet_onion_args(void)
{
    int failures = 0;
    struct app_context ctx;
    char *a_ok[] = { "z23", "-onlynet=onion", "-bind=127.0.0.1",
                     "-observation=0" };
    char *a_bad[] = { "z23", "-onlynet=clearnet" };
    char *a_obs[] = { "z23", "-observation=0" };
    char *a_def[] = { "z23" };

    int rc = onlynet_parse(a_ok, 4, &ctx);
    if (app_tor_real_build_linked())
        APPCTX_CHECK("-onlynet=onion -observation=0 parses",
                     rc == -1 && ctx.onlynet_onion && ctx.observation_off);
    else
        APPCTX_CHECK("-onlynet=onion is refused on a tor-stub build",
                     rc == 1);
    APPCTX_CHECK("an unknown -onlynet value is refused",
                 onlynet_parse(a_bad, 2, &ctx) == 1);
    APPCTX_CHECK("-observation=0 alone parses",
                 onlynet_parse(a_obs, 2, &ctx) == -1 &&
                 ctx.observation_off && !ctx.onlynet_onion);
    APPCTX_CHECK("both switches default off",
                 onlynet_parse(a_def, 1, &ctx) == -1 &&
                 !ctx.observation_off && !ctx.onlynet_onion);

    /* The pure admission, with the Tor identity injected. */
    app_context_defaults(&ctx);
    APPCTX_CHECK("flag off: nothing to refuse",
                 app_onlynet_onion_refusal(&ctx, false) == NULL);
    ctx.onlynet_onion = true;
    ctx.p2p_bind_address = "127.0.0.1";
    APPCTX_CHECK("-onlynet=onion + loopback bind + real tor is accepted",
                 app_onlynet_onion_refusal(&ctx, true) == NULL);
    APPCTX_CHECK("-onlynet=onion on a tor-stub build is refused",
                 app_onlynet_onion_refusal(&ctx, false) != NULL);
    ctx.no_tor = true;
    APPCTX_CHECK("-onlynet=onion with -no-tor is refused",
                 app_onlynet_onion_refusal(&ctx, true) != NULL);
    ctx.no_tor = false;
    ctx.addnode_peers[ctx.n_addnode_peers++] = "1.2.3.4:8033";
    APPCTX_CHECK("-onlynet=onion with a clearnet -addnode is refused",
                 app_onlynet_onion_refusal(&ctx, true) != NULL);
    ctx.addnode_peers[0] = ONLYNET_ONION_A ":8033";
    APPCTX_CHECK("-onlynet=onion with an .onion -addnode is accepted",
                 app_onlynet_onion_refusal(&ctx, true) == NULL);
    ctx.p2p_bind_address = NULL;
    APPCTX_CHECK("-onlynet=onion without -bind is refused (no inbound)",
                 app_onlynet_onion_refusal(&ctx, true) != NULL);
    ctx.p2p_bind_address = "0.0.0.0";
    APPCTX_CHECK("-onlynet=onion with a public bind is refused",
                 app_onlynet_onion_refusal(&ctx, true) != NULL);
    return failures;
}

static int onlynet_addrman_count(struct connman *cm)
{
    zcl_mutex_lock(&cm->manager.addrman.cs);
    size_t n = addrman_size(&cm->manager.addrman);
    zcl_mutex_unlock(&cm->manager.addrman.cs);
    return (int)n;
}

static int test_onlynet_onion_dial_and_seed_walk(void)
{
    int failures = 0;
    static const char dir[] =
        "{\"nodes\":[{\"onion\":\"" ONLYNET_ONION_B "\",\"port\":8033,"
        "\"clearnet_ip\":\"93.184.216.34\",\"clearnet_port\":8033},"
        "{\"clearnet_ip\":\"1.1.1.1\",\"clearnet_port\":8033}]}";
    struct onion_relay_hint hints[4];
    memset(hints, 0, sizeof(hints));
    APPCTX_CHECK("fixture directory carries an onion hint to harvest",
                 onion_directory_parse_relay_hints(dir, NULL, hints, 4) == 1);

    chain_params_select(CHAIN_MAIN);
    struct connman cm;
    struct node_signals sigs;
    memset(&sigs, 0, sizeof(sigs));
    bool ok = connman_init(&cm, chain_params_get(), &sigs);
    APPCTX_CHECK("connman_init for the seed-walk fixture", ok);
    if (!ok)
        return failures;

    netbase_set_onlynet_onion(false);
    int before = onlynet_addrman_count(&cm);
    int added = connman_apply_onion_seed_directory_for_test(
        &cm, ONLYNET_ONION_A, (const uint8_t *)dir, sizeof(dir) - 1);
    APPCTX_CHECK("flag off: the walk imports clearnet endpoints (unchanged)",
                 added == 2 && onlynet_addrman_count(&cm) == before + 2);
    connman_free(&cm);

    if (!connman_init(&cm, chain_params_get(), &sigs))
        return failures + 1;
    netbase_set_onlynet_onion(true);
    before = onlynet_addrman_count(&cm);
    added = connman_apply_onion_seed_directory_for_test(
        &cm, ONLYNET_ONION_A, (const uint8_t *)dir, sizeof(dir) - 1);
    APPCTX_CHECK("-onlynet=onion: the walk adds zero clearnet endpoints",
                 added == 0 && onlynet_addrman_count(&cm) == before);

    struct net_service clear, loop;
    net_service_init(&clear);
    net_service_init(&loop);
    const unsigned char clear_ip[4] = { 93, 184, 216, 34 };
    const unsigned char loop_ip[4] = { 127, 0, 0, 1 };
    net_addr_set_ipv4(&clear.addr, clear_ip);
    net_addr_set_ipv4(&loop.addr, loop_ip);
    clear.port = loop.port = 8033;
    APPCTX_CHECK("-onlynet=onion: the dialer admits no clearnet candidate",
                 !netbase_clearnet_dial_allowed(&clear) &&
                 netbase_clearnet_dial_allowed(&loop));
    zcl_socket_t s = ZCL_INVALID_SOCKET;
    APPCTX_CHECK("-onlynet=onion: connect_socket_start refuses clearnet",
                 connect_socket_start(&clear, &s) ==
                     ZCL_CONNECT_START_ERROR && s == ZCL_INVALID_SOCKET);
    struct net_address caddr;
    net_address_init(&caddr);
    caddr.svc = clear;
    connman_open_connection(&cm, &caddr);
    APPCTX_CHECK("-onlynet=onion: a clearnet addnode is not queued",
                 cm.num_addnodes == 0);
    netbase_set_onlynet_onion(false);
    APPCTX_CHECK("flag off: every dial is admitted again",
                 netbase_clearnet_dial_allowed(&clear));
    connman_free(&cm);
    return failures;
}

/* ── The Android app's node arguments: clearnet leak before, none after ──
 *
 * Before: -tor -onion-persist leaves -onlynet off, so every clearnet dial gate
 * (netbase_clearnet_dial_allowed: connman_dialer.c candidate filter and
 * connect_socket_start, netbase.c) admits a public peer, and the DNS seed pass
 * (connman.c dns_seed_resolve: getaddrinfo) resolves a seed into addrman.
 * After: the app also passes -onlynet=onion -bind=127.0.0.1 and both are closed.
 * The seed is a numeric literal, so the lookup needs no network. */
static int phone_node_leaks(char **argv, int argc, bool expect_private)
{
    int failures = 0;
    struct app_context ctx;
    bool parsed = onlynet_parse(argv, argc, &ctx) == -1;
    if (expect_private && !app_tor_real_build_linked()) {
        /* A Tor-stub test binary refuses the flag at parse time: report the parse and admission checks as
         * unobserved, never as passed, and check the dial gates with the flag set directly. */
        printf("UNOBSERVED (app_context: the phone arguments parse and pass -onlynet=onion admission; Tor-stub test binary)\n");
        ctx.onlynet_onion = true;
    } else {
        APPCTX_CHECK("the phone arguments parse", parsed);
        if (expect_private)
            APPCTX_CHECK("the phone arguments pass -onlynet=onion admission",
                         app_onlynet_onion_refusal(&ctx, true) == NULL);
    }
    APPCTX_CHECK(expect_private ? "private phone arguments set -onlynet=onion" : "today's phone arguments leave -onlynet off",
                 ctx.onlynet_onion == expect_private);

    static struct chain_params params;
    params = *chain_params_get();
    params.nFixedSeeds = 0;
    params.nSeeds = 1;
    snprintf(params.vSeeds[0].host, sizeof(params.vSeeds[0].host), "8.8.8.8");
    struct connman cm;
    struct node_signals sigs;
    memset(&sigs, 0, sizeof(sigs));
    if (!connman_init(&cm, &params, &sigs))
        return failures + 1;
    netbase_set_onlynet_onion(ctx.onlynet_onion);
    struct net_service peer;
    net_service_init(&peer);
    const unsigned char public_ip[4] = { 8, 8, 8, 8 };
    net_addr_set_ipv4(&peer.addr, public_ip);
    peer.port = 8033;
    int before = onlynet_addrman_count(&cm);
    connman_kick_seed_discovery(&cm);
    int seeded = onlynet_addrman_count(&cm) - before;
    zcl_socket_t s = ZCL_INVALID_SOCKET;
    if (expect_private) {
        APPCTX_CHECK("private: no clearnet dial is admitted", !netbase_clearnet_dial_allowed(&peer));
        APPCTX_CHECK("private: a clearnet connect is refused before any socket",
                     connect_socket_start(&peer, &s) == ZCL_CONNECT_START_ERROR && s == ZCL_INVALID_SOCKET);
        APPCTX_CHECK("private: the DNS seed pass resolves nothing", seeded == 0);
    } else {
        APPCTX_CHECK("today: a public clearnet peer is admitted for a direct dial", netbase_clearnet_dial_allowed(&peer));
        APPCTX_CHECK("today: the DNS seed pass resolves a seed into addrman", seeded == 1);
    }
    netbase_set_onlynet_onion(false);
    connman_free(&cm);
    return failures;
}

static int test_phone_node_arguments(void)
{
    char *today[] = { "z23", "-operator-lane=canonical", "-tor", "-onion-persist" };
    char *private_mode[] = { "z23", "-operator-lane=canonical", "-tor", "-onion-persist", "-onlynet=onion", "-bind=127.0.0.1" };
    return phone_node_leaks(today, 4, false) + phone_node_leaks(private_mode, 6, true);
}

static size_t onlynet_test_peer_source(void *ctx,
                                       struct boot_bundle_peer_seed *out,
                                       size_t max)
{
    (void)ctx;
    if (max < 1)
        return 0;
    memset(&out[0], 0, sizeof(out[0]));
    snprintf(out[0].host, sizeof(out[0].host), "203.0.113.5");
    out[0].port = 18034;
    return 1;
}

/* ── -onlynet=onion review fixes: boot fetch, operator flags, DNS, NAT ─ */
static int test_onlynet_clearnet_leaks_closed(void)
{
    int failures = 0;
    struct app_context ctx;

    /* 1. boot bundle fetch: no hardcoded clearnet seed with the flag. */
    boot_bundle_fetch_set_peer_source(onlynet_test_peer_source, NULL);
    app_context_defaults(&ctx);
    size_t open_seeds = boot_bundle_fetch_seed_count(&ctx);
    ctx.onlynet_onion = true;
    APPCTX_CHECK("default: the bundle fetch offers a discovered clearnet peer",
                 open_seeds == 1);
    APPCTX_CHECK("-onlynet=onion: the bundle fetch seed list holds no "
                 "clearnet seed", boot_bundle_fetch_seed_count(&ctx) == 0);
    boot_bundle_fetch_set_peer_source(NULL, NULL);

    /* 1b. the rom fetch transport refuses a clearnet host before resolving. */
    char buf[256];
    unsigned before = rom_fetch_resolve_count_for_test();
    netbase_set_onlynet_onion(true);
    APPCTX_CHECK("-onlynet=onion: rom fetch to a clearnet host fails",
                 !rom_fetch_get_directory("example.com", 18034, buf,
                                          sizeof(buf)));
    APPCTX_CHECK("-onlynet=onion: ... and never reached getaddrinfo",
                 rom_fetch_resolve_count_for_test() == before);
    netbase_set_onlynet_onion(false);
    (void)rom_fetch_get_directory("localhost", 1, buf, sizeof(buf));
    APPCTX_CHECK("default: the rom fetch route still resolves",
                 rom_fetch_resolve_count_for_test() == before + 1);

    /* 2. operator flags that reach fs_client_sync are refused. */
    const char *const flag_cases[] = { "-fileservice=203.0.113.9",
                                       "-filesync=203.0.113.9",
                                       "-allow-clearnet-snapshot-fetch" };
    for (size_t i = 0; i < sizeof(flag_cases) / sizeof(flag_cases[0]); i++) {
        char *argv[] = { "z23", "-onlynet=onion", "-bind=127.0.0.1",
                         (char *)flag_cases[i] };
        APPCTX_CHECK(flag_cases[i],
                     ((void)onlynet_parse(argv, 4, &ctx), ctx.onlynet_onion &&
                      app_onlynet_onion_refusal(&ctx, true) != NULL));
    }
    app_context_defaults(&ctx);
    ctx.onlynet_onion = true;
    ctx.p2p_bind_address = "127.0.0.1";
    APPCTX_CHECK("none of those flags: accepted",
                 app_onlynet_onion_refusal(&ctx, true) == NULL);

    /* defence in depth: the client and the sockaddr gate refuse clearnet. */
    netbase_set_onlynet_onion(true);
    struct sockaddr_in pub = { .sin_family = AF_INET };
    struct sockaddr_in lo = { .sin_family = AF_INET };
    pub.sin_addr.s_addr = htonl(0xCB007109u);
    lo.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    APPCTX_CHECK("-onlynet=onion: fs_client_sync refuses a clearnet host",
                 !fs_client_sync("203.0.113.9", 18034, "build", NULL));
    APPCTX_CHECK("-onlynet=onion: a public sockaddr is refused",
                 !netbase_sockaddr_dial_allowed((struct sockaddr *)&pub,
                                                sizeof(pub)));
    APPCTX_CHECK("-onlynet=onion: a loopback sockaddr is allowed",
                 netbase_sockaddr_dial_allowed((struct sockaddr *)&lo,
                                               sizeof(lo)));
    APPCTX_CHECK("-onlynet=onion: host strings",
                 !netbase_host_dial_allowed("example.com") &&
                 !netbase_host_dial_allowed("203.0.113.9:8033") &&
                 netbase_host_dial_allowed("127.0.0.1:8033") &&
                 netbase_host_dial_allowed("localhost") &&
                 netbase_host_dial_allowed(ONLYNET_ONION_A ":8033"));

    /* 4a. a clearnet DNS name never resolves (lookup_host chokepoint). */
    struct net_addr res[1];
    size_t nres = 0;
    APPCTX_CHECK("-onlynet=onion: lookup_host refuses a DNS name",
                 !lookup_host("example.com", res, 1, &nres, true));

    /* 3. NAT / UPnP is never probed. */
    unsigned probes = nat_probe_count_for_test();
    uint8_t ip[4];
    APPCTX_CHECK("-onlynet=onion: port mapping is skipped",
                 !nat_add_port_mapping(8033, 8033, 60, "TCP", ip) &&
                 !nat_discover_public_ip(ip) &&
                 nat_probe_count_for_test() == probes);
    netbase_set_onlynet_onion(false);
    (void)nat_discover_public_ip(ip);
    APPCTX_CHECK("default: the NAT probe still runs",
                 nat_probe_count_for_test() == probes + 1);

    /* 4b. connman_add_seed_node refuses a clearnet host before resolving. */
    struct connman cm;
    struct node_signals sigs;
    memset(&sigs, 0, sizeof(sigs));
    chain_params_select(CHAIN_MAIN);
    if (!connman_init(&cm, chain_params_get(), &sigs)) {
        APPCTX_CHECK("connman_init for the seed-node fixture", false);
        return failures;
    }
    netbase_set_onlynet_onion(true);
    int addrs = onlynet_addrman_count(&cm);
    connman_add_seed_node(&cm, "8.8.8.8", 8033);
    APPCTX_CHECK("-onlynet=onion: a clearnet seed node is not added",
                 onlynet_addrman_count(&cm) == addrs);
    netbase_set_onlynet_onion(false);
    connman_add_seed_node(&cm, "8.8.8.8", 8033);
    APPCTX_CHECK("default: the same seed node is added",
                 onlynet_addrman_count(&cm) == addrs + 1);
    connman_free(&cm);
    return failures;
}

/* A response buffer under 1 KiB must not fall through to the telemetry. */
/* The legacy zclassicd RPC client (mirror sync, UTXO parity) dials a numeric
 * host: under -onlynet=onion a non-loopback one is refused before connect.
 * 192.0.2.1 is TEST-NET-1, never routed. */
static int test_onlynet_legacy_rpc(void)
{
    int failures = 0;
    char err[160] = {0};
    char *resp = NULL;
    netbase_set_onlynet_onion(true);
    bool ok = legacy_rpc_call("192.0.2.1", 8023, "u", "p", "{}", &resp,
                              err, sizeof(err));
    netbase_set_onlynet_onion(false);
    free(resp);
    APPCTX_CHECK("-onlynet=onion: the legacy RPC refuses a clearnet host "
                 "before connect", !ok && strstr(err, "refused") != NULL);
    return failures;
}

static int test_observation_small_buffer(void)
{
    int failures = 0;
    uint8_t resp[512];
    memset(resp, 'X', sizeof(resp));
    mesh_observation_set_public_disabled(true);
    size_t n = observation_site_handle_request("GET", "/observation.json",
                                               NULL, 0, resp, sizeof(resp));
    APPCTX_CHECK("-observation=0 with a 512-byte buffer: 404, no telemetry",
                 n > 0 && n < sizeof(resp) &&
                 memcmp(resp, "HTTP/1.1 404", 12) == 0);
    mesh_observation_set_public_disabled(false);
    return failures;
}

static int test_observation_switch(void)
{
    int failures = 0;
    uint8_t resp[4096];
    mesh_observation_set_public_disabled(true);
    size_t n = observation_site_handle_request("GET", "/observation.json",
                                               NULL, 0, resp,
                                               sizeof(resp) - 1);
    resp[n < sizeof(resp) ? n : sizeof(resp) - 1] = 0;
    APPCTX_CHECK("-observation=0: 404 with the operator reason",
                 n > 0 && strstr((char *)resp, "404 Not Found") &&
                 strstr((char *)resp,
                        "disabled by operator (-observation=0)"));
    mesh_observation_set_public_disabled(false);
    n = observation_site_handle_request("GET", "/observation.json", NULL, 0,
                                        resp, sizeof(resp) - 1);
    resp[n < sizeof(resp) ? n : sizeof(resp) - 1] = 0;
    APPCTX_CHECK("default: /observation.json is not disabled",
                 n == 0 || (!strstr((char *)resp, "404 Not Found") &&
                            !strstr((char *)resp, "disabled by operator")));
    return failures;
}

static bool app_context_defaults_paths_ports(const struct app_context *ctx)
{
    return ctx->datadir == NULL &&
           ctx->params_dir == NULL &&
           ctx->rpc_port == 18232 &&
           ctx->p2p_port == 8033 &&
           ctx->https_port == 8443;
}

static bool app_context_defaults_listen_profile(const struct app_context *ctx)
{
    return ctx->fs_port == 18034 &&
           ctx->listen &&
           ctx->checkpoints_enabled &&
           ctx->runtime_profile == ZCL_RUNTIME_FULL &&
           ctx->operator_lane == ZCL_OPERATOR_LANE_UNKNOWN;
}

static bool app_context_defaults_workers_flags(const struct app_context *ctx)
{
    return ctx->par_workers == 0 &&
           !ctx->no_services &&
           !ctx->no_legacy_auto_import &&
           !ctx->load_verify_boot &&
           ctx->load_snapshot_at_own_height == NULL;
}

static int app_context_check_defaults(void)
{
    int failures = 0;
    struct app_context ctx;
    memset(&ctx, 0xff, sizeof(ctx));

    app_context_defaults(&ctx);

    APPCTX_CHECK("defaults select full public node profile",
                 app_context_defaults_paths_ports(&ctx) &&
                 app_context_defaults_listen_profile(&ctx) &&
                 app_context_defaults_workers_flags(&ctx));
    return failures;
}

static int app_context_check_profile_parse(void)
{
    int failures = 0;
    enum zcl_runtime_profile profile = ZCL_RUNTIME_FULL;
    bool ok = true;
    static const struct {
        const char *name;
        enum zcl_runtime_profile want;
    } rows[] = {
        { "full", ZCL_RUNTIME_FULL },
        { "zclassic", ZCL_RUNTIME_ZCLASSIC_ONLY },
        { "zclassic-only", ZCL_RUNTIME_ZCLASSIC_ONLY },
        { "explorer", ZCL_RUNTIME_EXPLORER },
        { "onion", ZCL_RUNTIME_ONION_NODE },
        { "onion-node", ZCL_RUNTIME_ONION_NODE },
        { "legacy", ZCL_RUNTIME_LEGACY_COMPAT },
        { "legacy-compat", ZCL_RUNTIME_LEGACY_COMPAT },
        { "light", ZCL_RUNTIME_LIGHT },
    };

    for (size_t i = 0; i < sizeof rows / sizeof rows[0]; i++)
        ok = ok && app_runtime_profile_parse(rows[i].name, &profile) &&
             profile == rows[i].want;
    ok = ok && !app_runtime_profile_parse("unknown", &profile);
    ok = ok && !app_runtime_profile_parse(NULL, &profile);
    ok = ok && !app_runtime_profile_parse("full", NULL);

    APPCTX_CHECK("runtime profile names and aliases parse", ok);
    return failures;
}

static int app_context_check_profile_names(void)
{
    int failures = 0;

    APPCTX_CHECK("runtime profile names are stable",
                 strcmp(app_runtime_profile_name(ZCL_RUNTIME_FULL), "full") == 0 &&
                 strcmp(app_runtime_profile_name(ZCL_RUNTIME_ZCLASSIC_ONLY),
                        "zclassic-only") == 0 &&
                 strcmp(app_runtime_profile_name(ZCL_RUNTIME_EXPLORER),
                        "explorer") == 0 &&
                 strcmp(app_runtime_profile_name(ZCL_RUNTIME_ONION_NODE),
                        "onion-node") == 0 &&
                 strcmp(app_runtime_profile_name(ZCL_RUNTIME_LIGHT),
                        "light") == 0 &&
                 strcmp(app_runtime_profile_name(ZCL_RUNTIME_LEGACY_COMPAT),
                        "legacy-compat") == 0 &&
                 strcmp(app_runtime_profile_name((enum zcl_runtime_profile)999),
                        "unknown") == 0);
    return failures;
}

static int app_context_check_lane_parse(void)
{
    int failures = 0;
    enum zcl_operator_lane lane = ZCL_OPERATOR_LANE_UNKNOWN;
    bool ok = true;
    static const struct {
        const char *name;
        enum zcl_operator_lane want;
    } rows[] = {
        { "canonical", ZCL_OPERATOR_LANE_CANONICAL },
        { "live", ZCL_OPERATOR_LANE_CANONICAL },
        { "main", ZCL_OPERATOR_LANE_CANONICAL },
        { "soak", ZCL_OPERATOR_LANE_SOAK },
        { "dev", ZCL_OPERATOR_LANE_DEV },
        { "development", ZCL_OPERATOR_LANE_DEV },
        { "test", ZCL_OPERATOR_LANE_TEST },
        { "ci", ZCL_OPERATOR_LANE_TEST },
        { "copy", ZCL_OPERATOR_LANE_COPY },
        { "repro", ZCL_OPERATOR_LANE_COPY },
        { "standby", ZCL_OPERATOR_LANE_STANDBY },
        { "unknown", ZCL_OPERATOR_LANE_UNKNOWN },
    };

    for (size_t i = 0; i < sizeof rows / sizeof rows[0]; i++)
        ok = ok && app_operator_lane_parse(rows[i].name, &lane) &&
             lane == rows[i].want;
    ok = ok && !app_operator_lane_parse("prod", &lane);
    ok = ok && !app_operator_lane_parse(NULL, &lane);
    ok = ok && !app_operator_lane_parse("canonical", NULL);

    APPCTX_CHECK("operator lane names and aliases parse", ok);
    return failures;
}

static int app_context_check_lane_names(void)
{
    int failures = 0;

    APPCTX_CHECK("operator lane names are stable",
                 strcmp(app_operator_lane_name(ZCL_OPERATOR_LANE_UNKNOWN),
                        "unknown") == 0 &&
                 strcmp(app_operator_lane_name(ZCL_OPERATOR_LANE_CANONICAL),
                        "canonical") == 0 &&
                 strcmp(app_operator_lane_name(ZCL_OPERATOR_LANE_SOAK),
                        "soak") == 0 &&
                 strcmp(app_operator_lane_name(ZCL_OPERATOR_LANE_DEV),
                        "dev") == 0 &&
                 strcmp(app_operator_lane_name(ZCL_OPERATOR_LANE_TEST),
                        "test") == 0 &&
                 strcmp(app_operator_lane_name(ZCL_OPERATOR_LANE_COPY),
                        "copy") == 0 &&
                 strcmp(app_operator_lane_name(ZCL_OPERATOR_LANE_STANDBY),
                        "standby") == 0 &&
                 strcmp(app_operator_lane_name((enum zcl_operator_lane)999),
                        "unknown") == 0);
    return failures;
}

static int app_context_check_zclassic_lean(void)
{
    int failures = 0;

    APPCTX_CHECK("zclassic-only profile stays lean",
                 !app_runtime_profile_has_explorer(ZCL_RUNTIME_ZCLASSIC_ONLY) &&
                 !app_runtime_profile_has_store(ZCL_RUNTIME_ZCLASSIC_ONLY) &&
                 !app_runtime_profile_has_file_service(
                     ZCL_RUNTIME_ZCLASSIC_ONLY) &&
                 !app_runtime_profile_has_onion(
                     ZCL_RUNTIME_ZCLASSIC_ONLY, false) &&
                 app_runtime_profile_has_onion(
                     ZCL_RUNTIME_ZCLASSIC_ONLY, true));
    return failures;
}

static bool app_context_surfaces_full_explorer(void)
{
    return app_runtime_profile_has_explorer(ZCL_RUNTIME_FULL) &&
           app_runtime_profile_has_store(ZCL_RUNTIME_FULL) &&
           app_runtime_profile_has_file_service(ZCL_RUNTIME_FULL) &&
           app_runtime_profile_has_explorer(ZCL_RUNTIME_EXPLORER) &&
           !app_runtime_profile_has_store(ZCL_RUNTIME_EXPLORER) &&
           !app_runtime_profile_has_file_service(ZCL_RUNTIME_EXPLORER);
}

static bool app_context_surfaces_onion_legacy(void)
{
    return app_runtime_profile_has_explorer(ZCL_RUNTIME_ONION_NODE) &&
           app_runtime_profile_has_store(ZCL_RUNTIME_ONION_NODE) &&
           app_runtime_profile_has_file_service(ZCL_RUNTIME_ONION_NODE) &&
           app_runtime_profile_has_onion(ZCL_RUNTIME_ONION_NODE, false) &&
           app_runtime_profile_has_explorer(ZCL_RUNTIME_LEGACY_COMPAT) &&
           app_runtime_profile_has_store(ZCL_RUNTIME_LEGACY_COMPAT) &&
           app_runtime_profile_has_file_service(ZCL_RUNTIME_LEGACY_COMPAT);
}

/* The light personal node: explorer/store/file-service surfaces off (the
 * phone wallet reaches it through P2P/RPC/onion, not through them), while
 * the onion answer still follows the Tor flag like every other profile. */
static bool app_context_surfaces_light(void)
{
    return !app_runtime_profile_has_explorer(ZCL_RUNTIME_LIGHT) &&
           !app_runtime_profile_has_store(ZCL_RUNTIME_LIGHT) &&
           !app_runtime_profile_has_file_service(ZCL_RUNTIME_LIGHT) &&
           !app_runtime_profile_has_onion(ZCL_RUNTIME_LIGHT, false) &&
           app_runtime_profile_has_onion(ZCL_RUNTIME_LIGHT, true);
}

static int app_context_check_profile_surfaces(void)
{
    int failures = 0;

    APPCTX_CHECK("application profiles expose expected surfaces",
                 app_context_surfaces_full_explorer() &&
                 app_context_surfaces_onion_legacy());
    APPCTX_CHECK("the light profile keeps explorer/store/file service off",
                 app_context_surfaces_light());
    return failures;
}

/* == -profile=light / -noexplorer / -par=N argv behavior ============= */

/* Every environment knob the light defaults and -par write (or a test of
 * theirs may read), so one helper can scrub and restore them all. */
static const char *const k_appctx_profile_envs[] = {
    "ZCL_BODY_HISTORY_BACKFILL_MODE",
    "ZCL_UTXO_MIRROR_MODE",
    "ZCL_LEGACY_ORACLE_MODE",
    "ZCL_NETWORK_CRAWLER",
    "ZCL_PV_WORKERS",
    "ZCL_PV_PARALLEL_MIN_SHIELDED",
    "ZCL_SV_PARALLEL_MIN_INPUTS",
    "ZCL_NO_PORTMAP",
};
#define APPCTX_PROFILE_ENV_COUNT \
    (sizeof(k_appctx_profile_envs) / sizeof(k_appctx_profile_envs[0]))

/* Windows has no unsetenv(); dropping the CRT variable is _putenv_s(name,""). */
static void appctx_env_unset(const char *name)
{
#if defined(_WIN32)
    (void)platform_environment_set(name, "", 1);
#else
    (void)unsetenv(name);
#endif
}

/* Drop every knob this suite writes, so one parse cannot observe a
 * previous parse's defaults (each case starts from a clean slate). */
static void appctx_env_clear(void)
{
    for (size_t i = 0; i < APPCTX_PROFILE_ENV_COUNT; i++)
        appctx_env_unset(k_appctx_profile_envs[i]);
}

struct appctx_env_save {
    char saved[APPCTX_PROFILE_ENV_COUNT][64];
    bool present[APPCTX_PROFILE_ENV_COUNT];
};

static void appctx_env_scrub(struct appctx_env_save *keep)
{
    for (size_t i = 0; i < APPCTX_PROFILE_ENV_COUNT; i++) {
        const char *v = getenv(k_appctx_profile_envs[i]);
        keep->present[i] = v != NULL;
        snprintf(keep->saved[i], sizeof(keep->saved[i]), "%s",
                 v ? v : "");
        appctx_env_unset(k_appctx_profile_envs[i]);
    }
}

static void appctx_env_restore(const struct appctx_env_save *keep)
{
    for (size_t i = 0; i < APPCTX_PROFILE_ENV_COUNT; i++) {
        if (keep->present[i])
            (void)platform_environment_set(k_appctx_profile_envs[i],
                                           keep->saved[i], 1);
        else
            appctx_env_unset(k_appctx_profile_envs[i]);
    }
}

/* Parse a full node argv the way main.c does: the args table first, then
 * the composition ladder (so GetArg/GetBoolArg reflect THIS argv). */
static int appctx_parse_profile(char **argv, int argc, struct app_context *ctx)
{
    bool show_metrics = false;
    ParseParameters(argc, (const char *const *)argv);
    app_context_defaults(ctx);
    return args_parse_node_options(argc, argv, ctx, &show_metrics);
}

static bool appctx_env_is(const char *name, const char *want)
{
    const char *v = getenv(name);
    return v != NULL && strcmp(v, want) == 0;
}

/* dumpstate `enabled` for one projection. A missing field is not "off". */
static bool appctx_dump_enabled(bool (*dump)(struct json_value *, const char *),
                                bool *enabled_out)
{
    struct json_value out;
    const struct json_value *field;
    json_init(&out);
    bool ok = dump(&out, NULL);
    field = json_get(&out, "enabled");
    *enabled_out = field && json_get_bool(field);
    json_free(&out);
    return ok && field != NULL;
}

/* Effective gate and both dumpstate readers, after the profile fold. The
 * enabled caches survive ParseParameters, so drop them before reading. */
static bool appctx_projection_enabled_is(bool address_on, bool tx_on)
{
    bool address_dump = false;
    bool tx_dump = false;
    address_index_enabled_reset_for_test();
    txindex_projection_enabled_reset_for_test();
    bool address_fn = address_index_enabled();
    bool tx_fn = txindex_projection_enabled();
    bool address_ok = appctx_dump_enabled(address_index_dump_state_json,
                                          &address_dump);
    bool tx_ok = appctx_dump_enabled(txindex_dump_state_json, &tx_dump);
    return address_ok && tx_ok &&
           address_fn == address_on && address_dump == address_on &&
           tx_fn == tx_on && tx_dump == tx_on;
}

/* One case per check family: the failure label is function-scoped, so
 * each TEST block below lives in its own function. */

static int appctx_light_defaults_applied(void)
{
    int failures = 0;
    char *argv[] = { "z23", "-profile=light" };
    struct app_context ctx;
    bool ok = appctx_parse_profile(argv, 2, &ctx) == -1;
    ok = ok && ctx.runtime_profile == ZCL_RUNTIME_LIGHT;
    ok = ok && ctx.no_bg_validation && ctx.no_portmap;
    ok = ok && appctx_env_is("ZCL_BODY_HISTORY_BACKFILL_MODE", "off");
    ok = ok && appctx_env_is("ZCL_UTXO_MIRROR_MODE", "off");
    ok = ok && appctx_env_is("ZCL_LEGACY_ORACLE_MODE", "off");
    ok = ok && appctx_env_is("ZCL_NETWORK_CRAWLER", "0");
    ok = ok && !boot_profile_has_explorer(&ctx);
    ok = ok && strcmp(GetArg("-addressindex", ""), "0") == 0 &&
           strcmp(GetArg("-txindex", ""), "0") == 0;
    ok = ok && !GetBoolArg("-addressindex", true) &&
           !GetBoolArg("-txindex", true);
    ok = ok && appctx_projection_enabled_is(false, false);
    APPCTX_CHECK("-profile=light applies the lightweight defaults", ok);
    return failures;
}

static int appctx_light_leaves_full_untouched(void)
{
    int failures = 0;
    char *argv[] = { "z23", "-profile=full" };
    struct app_context ctx;
    appctx_env_clear();  /* the light case above left its defaults behind */
    bool ok = appctx_parse_profile(argv, 2, &ctx) == -1;
    ok = ok && ctx.runtime_profile == ZCL_RUNTIME_FULL;
    ok = ok && !ctx.no_bg_validation && !ctx.no_portmap;
    ok = ok && getenv("ZCL_BODY_HISTORY_BACKFILL_MODE") == NULL &&
           getenv("ZCL_UTXO_MIRROR_MODE") == NULL &&
           getenv("ZCL_LEGACY_ORACLE_MODE") == NULL &&
           getenv("ZCL_NETWORK_CRAWLER") == NULL;
    ok = ok && boot_profile_has_explorer(&ctx);
    ok = ok && GetArg("-addressindex", NULL) == NULL &&
           GetArg("-txindex", NULL) == NULL;
    ok = ok && appctx_projection_enabled_is(true, true);
    APPCTX_CHECK("a full boot keeps every default it had today", ok);
    return failures;
}

static int appctx_plain_boot_keeps_indexes(void)
{
    int failures = 0;
    char *plain[] = { "z23" };
    struct app_context ctx;
    bool plain_ok = appctx_parse_profile(plain, 1, &ctx) == -1 &&
        ctx.runtime_profile == ZCL_RUNTIME_FULL &&
        GetArg("-addressindex", NULL) == NULL &&
        GetArg("-txindex", NULL) == NULL &&
        appctx_projection_enabled_is(true, true);
    APPCTX_CHECK("a boot with no -profile keeps both indexes enabled",
                 plain_ok);
    return failures;
}

static int appctx_light_explicit_flags_win(void)
{
    int failures = 0;
    struct app_context ctx;
    char *flag_first[] = { "z23", "-profile=light", "-txindex=1" };
    char *flag_last[] = { "z23", "-txindex=1", "-profile=light" };
    char *mode[] = { "z23", "-profile=light",
                     "-bodyhistorybackfill=throttled" };
    char *explorer[] = { "z23", "-profile=light", "-explorer" };

    bool order = appctx_parse_profile(flag_first, 3, &ctx) == -1 &&
        GetBoolArg("-txindex", false) &&
        appctx_projection_enabled_is(false, true) &&
        appctx_parse_profile(flag_last, 3, &ctx) == -1 &&
        GetBoolArg("-txindex", false) &&
        appctx_projection_enabled_is(false, true) &&
        ctx.runtime_profile == ZCL_RUNTIME_LIGHT;
    APPCTX_CHECK("an explicit -txindex=1 beats the light default in any "
                 "argv order", order);

    char *addr_first[] = { "z23", "-profile=light", "-addressindex=1" };
    char *addr_last[] = { "z23", "-addressindex=1", "-profile=light" };
    char *both[] = { "z23", "-txindex=1", "-profile=light", "-addressindex=1" };
    bool address_order = appctx_parse_profile(addr_first, 3, &ctx) == -1 &&
        appctx_projection_enabled_is(true, false) &&
        appctx_parse_profile(addr_last, 3, &ctx) == -1 &&
        appctx_projection_enabled_is(true, false) &&
        appctx_parse_profile(both, 4, &ctx) == -1 &&
        appctx_projection_enabled_is(true, true);
    APPCTX_CHECK("an explicit -addressindex=1 beats the light default, "
                 "and naming both indexes enables both", address_order);

    bool kept = appctx_parse_profile(mode, 3, &ctx) == -1 &&
        appctx_env_is("ZCL_BODY_HISTORY_BACKFILL_MODE", "throttled");
    APPCTX_CHECK("an explicit -bodyhistorybackfill beats the light default",
                 kept);

    bool explorer_on = appctx_parse_profile(explorer, 3, &ctx) == -1 &&
        boot_profile_has_explorer(&ctx);
    APPCTX_CHECK("an explicit -explorer re-enables the light explorer",
                 explorer_on);
    return failures;
}

static int appctx_noexplorer_gates_predicates(void)
{
    int failures = 0;
    struct app_context ctx;
    char *off[] = { "z23", "-noexplorer" };
    char *off_eq[] = { "z23", "-explorer=0" };
    char *on_eq[] = { "z23", "-explorer=1" };
    char *plain[] = { "z23" };

    bool off_ok = appctx_parse_profile(off, 2, &ctx) == -1 &&
        !boot_profile_has_explorer(&ctx);
    /* The catchup projections read the same flag through the table, so
     * the operator's one off switch covers them too. */
    bool flag_reads_off = !GetBoolArg("-explorer", true);
    bool off_eq_ok = appctx_parse_profile(off_eq, 2, &ctx) == -1 &&
        !boot_profile_has_explorer(&ctx);
    APPCTX_CHECK("-noexplorer and -explorer=0 both turn every explorer "
                 "predicate off", off_ok && flag_reads_off && off_eq_ok);

    bool on_eq_ok = appctx_parse_profile(on_eq, 2, &ctx) == -1 &&
        boot_profile_has_explorer(&ctx);
    bool plain_ok = appctx_parse_profile(plain, 1, &ctx) == -1 &&
        boot_profile_has_explorer(&ctx);
    APPCTX_CHECK("the default and -explorer=1 keep the explorer on",
                 on_eq_ok && plain_ok);
    return failures;
}

static bool appctx_par_case(const char *value, int want)
{
    char flag[32];
    char *argv[2] = { "z23", NULL };
    int argc = 1;
    if (value) {
        snprintf(flag, sizeof(flag), "-par=%s", value);
        argv[1] = flag;
        argc = 2;
    }
    struct app_context ctx;
    return appctx_parse_profile(argv, argc, &ctx) == -1 &&
        ctx.par_workers == want;
}

static int appctx_par_workers_parse_and_clamp(void)
{
    int failures = 0;
    /* NULL = the flag is absent entirely. Garbage, negatives and
     * out-of-int-range values read as 0 (automatic); 999 clamps to
     * APP_PAR_WORKERS_MAX. */
    static const struct {
        const char *value;
        int want;
    } rows[] = {
        { "1", 1 },
        { "2", 2 },
        { "0", 0 },
        { "-5", 0 },
        { "banana", 0 },
        { "999", APP_PAR_WORKERS_MAX },
        { "2147483648", 0 },
        { NULL, 0 },
    };
    bool ok = true;
    for (size_t i = 0; i < sizeof rows / sizeof rows[0]; i++)
        ok = ok && appctx_par_case(rows[i].value, rows[i].want);
    APPCTX_CHECK("-par=N parses and clamps to 0..APP_PAR_WORKERS_MAX", ok);
    return failures;
}

static int appctx_par_helper_clamps(void)
{
    int failures = 0;
    bool ok = app_verify_worker_count(0) == 0 &&
              app_verify_worker_count(-3) == 0 &&
              app_verify_worker_count(1) == 1 &&
              app_verify_worker_count(8) == 8 &&
              app_verify_worker_count(APP_PAR_WORKERS_MAX) ==
                  APP_PAR_WORKERS_MAX &&
              app_verify_worker_count(APP_PAR_WORKERS_MAX + 1) ==
                  APP_PAR_WORKERS_MAX &&
              app_verify_worker_count(999) == APP_PAR_WORKERS_MAX;
    APPCTX_CHECK("the worker-count helper clamps every input", ok);
    return failures;
}

static int appctx_par_env_honored(void)
{
    int failures = 0;
    struct app_context ctx;
    char *one[] = { "z23", "-par=1" };
    char *two[] = { "z23", "-par=2" };
    char *huge[] = { "z23", "-par=999" };
    char *absent[] = { "z23" };

    appctx_env_clear();
    bool one_ok = appctx_parse_profile(one, 2, &ctx) == -1 &&
        appctx_env_is("ZCL_PV_WORKERS", "1") &&
        appctx_env_is("ZCL_PV_PARALLEL_MIN_SHIELDED", "1000000") &&
        appctx_env_is("ZCL_SV_PARALLEL_MIN_INPUTS", "1000000");
    APPCTX_CHECK("-par=1 caps the pool at one worker and forces the "
                 "serial sweep thresholds", one_ok);

    appctx_env_clear();
    bool two_ok = appctx_parse_profile(two, 2, &ctx) == -1 &&
        appctx_env_is("ZCL_PV_WORKERS", "2") &&
        getenv("ZCL_PV_PARALLEL_MIN_SHIELDED") == NULL &&
        getenv("ZCL_SV_PARALLEL_MIN_INPUTS") == NULL;
    APPCTX_CHECK("-par=2 caps the pool without forcing serial sweeps", two_ok);

    appctx_env_clear();
    bool huge_ok = appctx_parse_profile(huge, 2, &ctx) == -1 &&
        appctx_env_is("ZCL_PV_WORKERS", "16");
    APPCTX_CHECK("-par=999 hands the pool the clamped helper value", huge_ok);

    appctx_env_clear();
    bool absent_ok = appctx_parse_profile(absent, 1, &ctx) == -1 &&
        getenv("ZCL_PV_WORKERS") == NULL;
    APPCTX_CHECK("no -par leaves the pool knobs untouched", absent_ok);

    appctx_env_clear();
    (void)platform_environment_set("ZCL_PV_WORKERS", "3", 1);
    char *two_again[] = { "z23", "-par=2" };
    bool shell_wins = appctx_parse_profile(two_again, 2, &ctx) == -1 &&
        appctx_env_is("ZCL_PV_WORKERS", "3");
    APPCTX_CHECK("an operator's exported ZCL_PV_WORKERS beats -par",
                 shell_wins);
    return failures;
}

static int appctx_light_profile_from_config(void)
{
    int failures = 0;
    struct app_context ctx;
    bool show_metrics = false;
    char *plain[] = { "z23" };

    /* Config-loaded profile=light and par=2 (in args table via SetArgDefault)
     * must activate ZCL_RUNTIME_LIGHT and apply all light-profile defaults. */
    appctx_env_clear();
    ParseParameters(1, (const char *const *)plain);
    (void)SetArgDefault("-profile", "light");
    (void)SetArgDefault("-par", "2");
    app_context_defaults(&ctx);
    bool conf_ok = args_parse_node_options(1, plain, &ctx, &show_metrics) == -1 &&
        ctx.runtime_profile == ZCL_RUNTIME_LIGHT &&
        ctx.no_bg_validation && ctx.no_portmap &&
        ctx.par_workers == 2 &&
        appctx_env_is("ZCL_BODY_HISTORY_BACKFILL_MODE", "off") &&
        appctx_env_is("ZCL_PV_WORKERS", "2") &&
        !boot_profile_has_explorer(&ctx);
    APPCTX_CHECK("profile=light and par=2 from config apply lightweight defaults",
                 conf_ok);

    /* Explicit argv -profile=full must still override config profile=light. */
    appctx_env_clear();
    char *override[] = { "z23", "-profile=full" };
    ParseParameters(2, (const char *const *)override);
    (void)SetArgDefault("-profile", "light");
    app_context_defaults(&ctx);
    bool ov_ok = args_parse_node_options(2, override, &ctx, &show_metrics) == -1 &&
        ctx.runtime_profile == ZCL_RUNTIME_FULL &&
        boot_profile_has_explorer(&ctx);
    APPCTX_CHECK("explicit argv -profile=full overrides config profile=light",
                 ov_ok);
    return failures;
}

static int test_runtime_profile_light_argv(void)
{
    struct appctx_env_save keep;
    int failures = 0;
    appctx_env_scrub(&keep);
    failures += appctx_light_defaults_applied();
    failures += appctx_light_leaves_full_untouched();
    failures += appctx_plain_boot_keeps_indexes();
    failures += appctx_light_explicit_flags_win();
    failures += appctx_noexplorer_gates_predicates();
    failures += appctx_light_profile_from_config();
    appctx_env_restore(&keep);

    char *clear[] = { "z23" };
    ParseParameters(1, (const char *const *)clear);
    address_index_enabled_reset_for_test();
    txindex_projection_enabled_reset_for_test();
    return failures;
}

static int test_par_workers(void)
{
    struct appctx_env_save keep;
    int failures = 0;
    appctx_env_scrub(&keep);
    failures += appctx_par_workers_parse_and_clamp();
    failures += appctx_par_helper_clamps();
    failures += appctx_par_env_honored();
    appctx_env_restore(&keep);

    char *clear[] = { "z23" };
    ParseParameters(1, (const char *const *)clear);
    return failures;
}

/* ── --help is a short "Start here" block; --help-all is the full list ── */

/* Parse the node flags `z23 <flag>` with stdout redirected to an unnamed
 * temp file; *rc_out is the parser's exit code. Returns the captured text
 * (malloc'd, NUL-terminated), or NULL when capture or the restore failed. */
static char *appctx_capture_help(const char *argv0, const char *flag,
                                 size_t *len_out, int *rc_out)
{
    char *argv[] = { (char *)argv0, (char *)flag };
    struct app_context ctx;
    bool show_metrics = false;
    FILE *tmp = tmpfile();
    if (!tmp)
        return NULL;
    fflush(stdout);
    int saved = dup(STDOUT_FILENO);
    if (saved < 0 || dup2(fileno(tmp), STDOUT_FILENO) < 0) {
        if (saved >= 0)
            close(saved);
        fclose(tmp);
        return NULL;
    }
    app_context_defaults(&ctx);
    *rc_out = args_parse_node_options(2, argv, &ctx, &show_metrics);
    bool flushed = fflush(stdout) == 0;
    bool restored = dup2(saved, STDOUT_FILENO) >= 0;
    close(saved);
    if (!flushed || !restored) {
        fclose(tmp);
        fprintf(stderr, "app_context: could not %s stdout after %s\n",
                flushed ? "restore" : "flush", flag);
        return NULL;
    }
    long n = ftell(tmp);
    char *buf = n >= 0 ? calloc((size_t)n + 1, 1) : NULL;
    if (buf) {
        rewind(tmp);
        size_t got = fread(buf, 1, (size_t)n, tmp);
        if (got != (size_t)n || ferror(tmp)) {
            fprintf(stderr, "app_context: short read of %s output\n", flag);
            free(buf);
            buf = NULL;
        } else {
            buf[got] = '\0';
            *len_out = got;
        }
    }
    fclose(tmp);
    return buf;
}

static size_t appctx_count_lines(const char *s)
{
    size_t n = 0;
    for (; *s; s++)
        n += *s == '\n';
    return n;
}

/* Start-here text is pure single-width ASCII and stays on an 80-column
 * terminal with room for the cursor. */
static bool appctx_help_ascii_cols(const char *s, size_t max_cols)
{
    size_t col = 0;
    if (!s)
        return false;
    for (; *s; s++) {
        unsigned char c = (unsigned char)*s;
        if (c == '\n') {
            if (col > max_cols)
                return false;
            col = 0;
            continue;
        }
        if (c < 0x20 || c > 0x7e)
            return false;
        col++;
    }
    return col <= max_cols;
}

static int test_help_start_here_block(void)
{
    int failures = 0;
    size_t short_len = 0, all_len = 0;
    int short_rc = -1, all_rc = -1;
    char *shortb = appctx_capture_help("z23", "--help", &short_len, &short_rc);
    char *allb = appctx_capture_help("z23", "--help-all", &all_len, &all_rc);
    APPCTX_CHECK("help captured", shortb && allb);
    APPCTX_CHECK("--help and --help-all exit 0 from the flag parser",
                 short_rc == 0 && all_rc == 0);
    if (!shortb || !allb) {
        free(shortb);
        free(allb);
        return failures;
    }
    APPCTX_CHECK("--help starts with the Start here block",
                 strncmp(shortb, "Start here:\n", 12) == 0);
    APPCTX_CHECK("--help block is 10 lines",
                 appctx_count_lines(shortb) == 10);
    APPCTX_CHECK("--help names status, wiki, card, discover help, --help-all",
                 strstr(shortb, "z23 status") && strstr(shortb, "z23 wiki") &&
                 strstr(shortb, "z23 card") &&
                 strstr(shortb, "z23 discover help") &&
                 strstr(shortb, "--help-all"));
    APPCTX_CHECK("--help names lab run and fleet doctor",
                 strstr(shortb, "z23 lab run <file.c>   "
                        "Compile and run one C23 file in a sandbox") &&
                 strstr(shortb, "z23 fleet doctor       "
                        "Check your Personal Compute Network health"));
    APPCTX_CHECK("--help names the app front door",
                 strstr(shortb, "z23 app ") != NULL);
    APPCTX_CHECK("--help stays within 78 ASCII columns",
                 appctx_help_ascii_cols(shortb, 78));
    APPCTX_CHECK("--help-all keeps the full command list and node options",
                 strstr(allb, "Agent/operator API commands") &&
                 strstr(allb, "-datadir=<dir>") &&
                 appctx_count_lines(allb) > 100);
    APPCTX_CHECK("no doubled z23 prefix on any help entry",
                 strstr(allb, "z23 z23") == NULL &&
                 strstr(allb, "z23 zclassic23") == NULL);
    free(shortb);
    free(allb);
    return failures;
}

/* A full argv[0] path must not wrap the Start-here block. */
static int test_help_prog_basename_slash(void)
{
    int failures = 0;
    size_t len = 0;
    int rc_slash = -1, rc_mixed = -1;
    char *slash = appctx_capture_help(
        "/opt/z23/lanes/grok-ux-start-here-and-app-menu-1205/build/bin/z23-dev",
        "--help", &len, &rc_slash);
    char *mixed = appctx_capture_help("/opt/z23/build/bin\\z23-dev",
                                      "--help", &len, &rc_mixed);
    APPCTX_CHECK("slash and mixed help captured",
                 slash && mixed && rc_slash == 0 && rc_mixed == 0);
    if (!slash || !mixed) {
        free(slash);
        free(mixed);
        return failures;
    }
    APPCTX_CHECK("slash argv0 prints z23-dev",
                 strstr(slash, "z23-dev lab run <file.c>") &&
                 strstr(slash, "z23-dev fleet doctor") &&
                 strstr(slash, "/opt/") == NULL);
    APPCTX_CHECK("later separator wins",
                 strstr(mixed, "\n  z23-dev fleet doctor") &&
                 strstr(mixed, "/opt/") == NULL);
    APPCTX_CHECK("slash basename help fits 78 ASCII columns",
                 appctx_help_ascii_cols(slash, 78) &&
                 appctx_help_ascii_cols(mixed, 78));
    free(slash);
    free(mixed);
    return failures;
}

/* A Windows argv[0] uses backslash. A trailing separator falls back to z23. */
static int test_help_prog_basename_bslash(void)
{
    int failures = 0;
    size_t len = 0;
    int rc_bslash = -1, rc_empty = -1;
    char *bslash = appctx_capture_help(
        "D:\\very\\long\\windows\\checkout\\path\\that\\wraps\\an\\eighty"
        "\\column\\terminal\\bin\\z23",
        "--help", &len, &rc_bslash);
    char *empty = appctx_capture_help("D:\\bin\\", "--help", &len, &rc_empty);
    APPCTX_CHECK("backslash help captured",
                 bslash && empty && rc_bslash == 0 && rc_empty == 0);
    if (!bslash || !empty) {
        free(bslash);
        free(empty);
        return failures;
    }
    APPCTX_CHECK("backslash argv0 prints z23",
                 strstr(bslash, "\n  z23 lab run <file.c>") &&
                 strstr(bslash, "D:") == NULL &&
                 strstr(bslash, "windows") == NULL);
    APPCTX_CHECK("trailing separator falls back to z23",
                 strstr(empty, "\n  z23 lab run <file.c>") &&
                 strstr(empty, "D:") == NULL);
    APPCTX_CHECK("backslash basename help fits 78 ASCII columns",
                 appctx_help_ascii_cols(bslash, 78) &&
                 appctx_help_ascii_cols(empty, 78));
    free(bslash);
    free(empty);
    return failures;
}

/* The seven person-journey verbs on `z23 app`, in plain English, and
 * whole on an 80-column menu. A cut cell is marked with U+2026. */
static int test_app_menu_plain_summaries(void)
{
    static const struct {
        const char *path;
        const char *summary;
    } rows[] = {
        { "app.list", "See apps you can open, copy, and share" },
        { "app.open", "Launch an installed app locally" },
        { "app.copy", "Make your own editable copy of an app" },
        { "app.save", "Save edits to your app copy" },
        { "app.build", "Build your app copy from source" },
        { "app.share", "Sign and export your copy as a .z23share file" },
        { "app.receive", "Verify and install a friend's .z23share file" },
    };
    int failures = 0;
    char doc[ZCL_COMMAND_BRANCH_BUDGET + 1];
    char rendered[16384];
    struct zcl_cli_render_env env;
    const struct zcl_command_registry *reg = zcl_command_catalog();
    size_t n;
    size_t out_n;
    bool summaries_ok = true;
    memset(&env, 0, sizeof(env));
    env.human = true;
    env.ansi = false;
    env.width = 80;
    env.max_rows = 64;
    for (size_t i = 0; i < sizeof(rows) / sizeof(rows[0]); i++) {
        const struct zcl_command_spec *spec =
            zcl_command_registry_find(reg, rows[i].path, NULL);
        if (!spec || !spec->summary ||
            strcmp(spec->summary, rows[i].summary) != 0)
            summaries_ok = false;
    }
    APPCTX_CHECK("app journey summaries are plain English", summaries_ok);
    n = zcl_command_registry_menu_json(reg, "app", doc, sizeof(doc));
    APPCTX_CHECK("app menu fits the branch budget", n > 0 && n < sizeof(doc));
    if (n == 0)
        return failures;
    out_n = zcl_cli_render_doc(doc, n, "app", &env, rendered, sizeof(rendered));
    APPCTX_CHECK("app menu renders at 80 columns", out_n > 0);
    if (out_n == 0)
        return failures;
    summaries_ok = strstr(rendered, "\xE2\x80\xA6") == NULL;
    for (size_t i = 0; i < sizeof(rows) / sizeof(rows[0]); i++) {
        if (!strstr(rendered, rows[i].summary))
            summaries_ok = false;
    }
    APPCTX_CHECK("app menu shows each summary whole at 80 columns",
                 summaries_ok);
    return failures;
}

/* ── Onion-directory seed apply: characterization ──────────────────
 *
 * connman_apply_onion_seed_directory_for_test drives apply_onion_seed_directory
 * at depth 0 without pinning. These rows pin today's return value and the
 * addrman endpoints (IP, port, default-port fallback) it writes.
 *
 * Not reached here, named as uncovered: the pin_endpoints branch and the
 * depth-1 relay follow (both need a live Tor dial-ready state), and
 * onion_seed_directory_has_endpoint, which only runs inside
 * connman_run_onion_seed_pass behind that same dial-ready gate. */

struct seed_dir_ip_row {
    const char *name;
    const char *body;
    int want_added;
};

struct seed_dir_port_row {
    const char *name;
    const char *body;
    uint16_t want_port;
};

static const unsigned char seed_dir_ip_example[4] = { 93, 184, 216, 34 };
static const unsigned char seed_dir_ip_cloudflare[4] = { 1, 1, 1, 1 };
static struct node_signals g_seed_dir_sigs;

static bool seed_dir_init(struct connman *cm, const struct chain_params *params)
{
    memset(&g_seed_dir_sigs, 0, sizeof(g_seed_dir_sigs));
    return connman_init(cm, params, &g_seed_dir_sigs);
}

static int seed_dir_apply(struct connman *cm, const char *body)
{
    return connman_apply_onion_seed_directory_for_test(
        cm, ONLYNET_ONION_A, (const uint8_t *)body, strlen(body));
}

static bool seed_dir_present(struct connman *cm, const unsigned char ip[4],
                             uint16_t port)
{
    struct net_service svc;
    struct addr_info info;
    memset(&svc, 0, sizeof(svc));
    net_addr_set_ipv4(&svc.addr, ip);
    svc.port = port;
    return addrman_find_info(&cm->manager.addrman, &svc, &info);
}

static int test_seed_directory_apply_guards(void)
{
    int failures = 0;
    struct connman cm;
    chain_params_select(CHAIN_MAIN);
    netbase_set_onlynet_onion(false);
    bool ok = seed_dir_init(&cm, chain_params_get());
    APPCTX_CHECK("seed apply guards: connman_init for the fixture", ok);
    if (!ok)
        return failures + 1;

    int before = onlynet_addrman_count(&cm);
    APPCTX_CHECK("seed apply: NULL connman is refused (-1)",
                 connman_apply_onion_seed_directory_for_test(
                     NULL, ONLYNET_ONION_A, (const uint8_t *)"{}", 2) == -1);
    APPCTX_CHECK("seed apply: NULL onion is refused (-1)",
                 connman_apply_onion_seed_directory_for_test(
                     &cm, NULL, (const uint8_t *)"{}", 2) == -1);
    APPCTX_CHECK("seed apply: NULL body is refused (-1)",
                 connman_apply_onion_seed_directory_for_test(
                     &cm, ONLYNET_ONION_A, NULL, 0) == -1);
    APPCTX_CHECK("seed apply: refused calls write no endpoint",
                 onlynet_addrman_count(&cm) == before);
    connman_free(&cm);
    return failures;
}

static int test_seed_directory_apply_ip_rules(void)
{
    int failures = 0;
    static const struct seed_dir_ip_row rows[] = {
        { "no clearnet_ip key", "{}", 0 },
        { "empty ip string", "{\"clearnet_ip\":\"\"}", 0 },
        { "unterminated ip string", "{\"clearnet_ip\":\"1.1.1.1", 0 },
        { "all-zero ip", "{\"clearnet_ip\":\"0.0.0.0\"}", 0 },
        { "one non-zero octet", "{\"clearnet_ip\":\"0.0.0.1\"}", 1 },
        { "octet above 255", "{\"clearnet_ip\":\"256.1.1.1\"}", 0 },
        { "three octets only", "{\"clearnet_ip\":\"1.2.3\"}", 0 },
        { "trailing letter", "{\"clearnet_ip\":\"1.2.3.4x\"}", 0 },
        { "trailing space", "{\"clearnet_ip\":\"1.2.3.4 \"}", 0 },
        { "hostname not IPv4", "{\"clearnet_ip\":\"abc.onion\"}", 0 },
        { "broadcast accepted", "{\"clearnet_ip\":\"255.255.255.255\"}", 1 },
        { "bad record then good record",
          "{\"clearnet_ip\":\"0.0.0.0\"},{\"clearnet_ip\":\"1.1.1.1\"}", 1 },
    };
    chain_params_select(CHAIN_MAIN);
    netbase_set_onlynet_onion(false);
    struct connman cm;
    bool ok = seed_dir_init(&cm, chain_params_get());
    APPCTX_CHECK("seed apply ip rules: connman_init for the fixture", ok);
    if (!ok)
        return failures + 1;
    for (size_t i = 0; i < sizeof(rows) / sizeof(rows[0]); i++) {
        int got = seed_dir_apply(&cm, rows[i].body);
        printf("app_context: seed apply ip rule %s... ", rows[i].name);
        if (got == rows[i].want_added) printf("OK\n");
        else { printf("FAIL (got %d)\n", got); failures++; }
    }

    /* A 64-byte IP overflows the 64-byte scratch buffer: the record is
     * skipped and the scan resumes after it. */
    char ones[65];
    memset(ones, '1', 64);
    ones[64] = '\0';
    char big[128];
    snprintf(big, sizeof(big), "{\"clearnet_ip\":\"%s\"}", ones);
    APPCTX_CHECK("seed apply ip rule: 64-byte ip is skipped (0)",
                 seed_dir_apply(&cm, big) == 0);
    connman_free(&cm);
    return failures;
}

static int seed_dir_port_row_check(const struct chain_params *params,
                                   const char *name, const char *body,
                                   uint16_t want_port)
{
    int failures = 0;
    struct connman cm;
    if (!seed_dir_init(&cm, params))
        return failures + 1;
    int added = seed_dir_apply(&cm, body);
    APPCTX_CHECK(name,
                 added == 1 &&
                 seed_dir_present(&cm, seed_dir_ip_example, want_port));
    connman_free(&cm);
    return failures;
}

static int test_seed_directory_apply_port_rules(void)
{
    int failures = 0;
    chain_params_select(CHAIN_MAIN);
    netbase_set_onlynet_onion(false);
    struct chain_params custom = *chain_params_get();
    custom.nDefaultPort = 18044;

    static const struct seed_dir_port_row rows[] = {
        { "clearnet_port 9000 is used",
          "{\"clearnet_ip\":\"93.184.216.34\",\"clearnet_port\":9000}", 9000 },
        { "clearnet_port absent: params default port",
          "{\"clearnet_ip\":\"93.184.216.34\"}", 18044 },
        { "clearnet_port 0 falls back to params port",
          "{\"clearnet_ip\":\"93.184.216.34\",\"clearnet_port\":0}", 18044 },
        { "clearnet_port 65536 falls back to params port",
          "{\"clearnet_ip\":\"93.184.216.34\",\"clearnet_port\":65536}",
          18044 },
        { "clearnet_port 65535 accepted",
          "{\"clearnet_ip\":\"93.184.216.34\",\"clearnet_port\":65535}", 65535 },
        { "clearnet_port 1 accepted",
          "{\"clearnet_ip\":\"93.184.216.34\",\"clearnet_port\":1}", 1 },
        { "quoted clearnet_port falls back to params port",
          "{\"clearnet_ip\":\"93.184.216.34\",\"clearnet_port\":\"9000\"}",
          18044 },
        { "digits then text: strtoul reads the leading digits",
          "{\"clearnet_ip\":\"93.184.216.34\",\"clearnet_port\":12abc}", 12 },
    };
    for (size_t i = 0; i < sizeof(rows) / sizeof(rows[0]); i++)
        failures += seed_dir_port_row_check(&custom, rows[i].name,
                                            rows[i].body, rows[i].want_port);

    /* The port search window is 50 bytes from the end of the ip string:
     * a port 1 + pad bytes away is read; 1 + pad of 50 falls back. */
    char body[160];
    snprintf(body, sizeof(body),
             "{\"clearnet_ip\":\"93.184.216.34\",%*s\"clearnet_port\":9000}",
             48, "");
    failures += seed_dir_port_row_check(&custom,
                                        "port 49 bytes past ip is read",
                                        body, 9000);
    snprintf(body, sizeof(body),
             "{\"clearnet_ip\":\"93.184.216.34\",%*s\"clearnet_port\":9000}",
             49, "");
    failures += seed_dir_port_row_check(&custom,
                                        "port 50 bytes past ip falls back",
                                        body, 18044);

    /* Fallback when the params default port is itself out of range. */
    static const int bad_default[] = { 0, 70000 };
    for (size_t i = 0; i < sizeof(bad_default) / sizeof(bad_default[0]);
         i++) {
        struct chain_params p = *chain_params_get();
        p.nDefaultPort = bad_default[i];
        failures += seed_dir_port_row_check(&p,
                                            "bad params port: fallback 8033",
                                            "{\"clearnet_ip\":\"93.184.216.34\"}",
                                            8033);
    }
    return failures;
}

static int test_seed_directory_apply_records(void)
{
    int failures = 0;
    chain_params_select(CHAIN_MAIN);
    netbase_set_onlynet_onion(false);
    struct chain_params custom = *chain_params_get();
    custom.nDefaultPort = 18044;
    struct connman cm;
    bool ok = seed_dir_init(&cm, &custom);
    APPCTX_CHECK("seed apply records: connman_init for the fixture", ok);
    if (!ok)
        return failures + 1;

    /* Only well-formed clearnet records count; each is written with its own
     * port, and the all-zero record between them is skipped. */
    int got = seed_dir_apply(&cm,
        "{\"nodes\":[{\"clearnet_ip\":\"0.0.0.0\"},"
        "{\"clearnet_ip\":\"1.1.1.1\",\"clearnet_port\":9001},"
        "{\"clearnet_ip\":\"93.184.216.34\"}]}");
    APPCTX_CHECK("seed apply records: two valid of three are counted",
                 got == 2);
    APPCTX_CHECK("seed apply records: first record keeps its own port",
                 seed_dir_present(&cm, seed_dir_ip_cloudflare, 9001));
    APPCTX_CHECK("seed apply records: portless record takes params port",
                 seed_dir_present(&cm, seed_dir_ip_example, 18044));
    connman_free(&cm);

    /* Current behaviour, pinned as-is: a record with no clearnet_port takes
     * the next record's port when that port is within the 50-byte window. */
    ok = seed_dir_init(&cm, &custom);
    APPCTX_CHECK("seed apply records: connman_init for the bleed fixture", ok);
    if (!ok)
        return failures + 1;
    got = seed_dir_apply(&cm,
        "{\"clearnet_ip\":\"1.1.1.1\"},"
        "{\"clearnet_ip\":\"93.184.216.34\",\"clearnet_port\":9000}");
    APPCTX_CHECK("seed apply records: portless record reads the next port",
                 got == 2 &&
                 seed_dir_present(&cm, seed_dir_ip_cloudflare, 9000));
    connman_free(&cm);

    /* Onion-only and empty bodies add no clearnet endpoint. The onion hint is
     * harvested (its row learned), but the return value counts only clearnet
     * endpoints. */
    ok = seed_dir_init(&cm, &custom);
    APPCTX_CHECK("seed apply records: connman_init for the onion fixture", ok);
    if (!ok)
        return failures + 1;
    int before = onlynet_addrman_count(&cm);
    char onion_only[256];
    snprintf(onion_only, sizeof(onion_only),
             "{\"nodes\":[{\"onion\":\"%s\",\"port\":8033}]}", ONLYNET_ONION_B);
    APPCTX_CHECK("seed apply records: onion-only body adds zero (0)",
                 seed_dir_apply(&cm, onion_only) == 0);
    APPCTX_CHECK("seed apply records: empty body adds zero (0)",
                 seed_dir_apply(&cm, "") == 0);
    APPCTX_CHECK("seed apply records: onion-only and empty write no endpoint",
                 onlynet_addrman_count(&cm) == before);
    connman_free(&cm);
    return failures;
}

/* A configured onion endpoint is a NEW candidate, never a proven peer. */
static bool configured_onion_info(struct connman *cm, const char *host, uint16_t port,
                                  struct addr_info *info)
{
    struct net_service service;
    memset(&service, 0, sizeof(service));
    if (!net_addr_from_onion(host, &service.addr)) return false;
    service.port = port;
    return addrman_find_info(&cm->manager.addrman, &service, info);
}
static int test_configured_onion_backoff(struct connman *cm, const char *first,
                                        const char *second, struct addr_info *b)
{
    int failures = 0;
    addrman_attempt(&cm->manager.addrman, &b->addr.svc, 100000, false);
    struct addr_info before = {0}, after = {0};
    bool found_before = configured_onion_info(cm, second, 8033, &before);
    (void)connman_offer_configured_onions_for_test(cm, first);
    bool found_after = configured_onion_info(cm, second, 8033, &after);
    APPCTX_CHECK("configured onions: repeat preserves dial backoff",
                 found_before && found_after && before.attempts > 0 &&
                 before.attempts == after.attempts && before.last_try == after.last_try &&
                 before.last_success == after.last_success &&
                 connman_addrman_retry_cooldown_for_test(before.attempts) ==
                 connman_addrman_retry_cooldown_for_test(after.attempts));
    return failures;
}

static int test_configured_onion_known(const struct chain_params *params,
                                       const char *first, const char *second,
                                       const char *third, const char *fourth)
{
    int failures = 0;
    struct connman cm;
    struct addr_info b = {0}, c = {0};
    bool ok = seed_dir_init(&cm, params);
    APPCTX_CHECK("configured onions: known-self fixture initialized", ok);
    if (!ok) { netbase_set_onlynet_onion(false); return failures + 1; }
    (void)connman_offer_configured_onions_for_test(&cm, first);
    APPCTX_CHECK("configured onions: two distinct endpoints admitted",
                 onlynet_addrman_count(&cm) == 2 && configured_onion_info(&cm, second, 8033, &b) &&
                 configured_onion_info(&cm, third, 18033, &c));
    APPCTX_CHECK("configured onions: local, bad host, disallowed and zero ports excluded",
                 !configured_onion_info(&cm, first, 8033, &b) &&
                 !configured_onion_info(&cm, fourth, 8055, &b) &&
                 !configured_onion_info(&cm, third, 0, &b));
    APPCTX_CHECK("configured onions: endpoints remain unproven NEW",
                 configured_onion_info(&cm, second, 8033, &b) && !b.in_tried && !b.last_success &&
                 configured_onion_info(&cm, third, 18033, &c) && !c.in_tried && !c.last_success);
    failures += test_configured_onion_backoff(&cm, first, second, &b);
    APPCTX_CHECK("configured onions: repeat does not add duplicates", onlynet_addrman_count(&cm) == 2);
    connman_free(&cm);
    return failures;
}

static int test_configured_onion_seeds(void)
{
    int failures = 0;
    static const char first[] = "kfs4ogq3dtwseahgzz2grizug2wiwey2jhxmmnjeuqh64rs7fkl666qd.onion";
    static const char second[] = "motlbjlm5gwxnvjn52d2kz4xijsuli5qm2h263zbqqxhcvtnrejqqead.onion";
    char third[ONION_V3_ADDRESS_LEN + 1], fourth[ONION_V3_ADDRESS_LEN + 1];
    uint8_t pub[32];
    memset(pub, 3, sizeof(pub));
    APPCTX_CHECK("configured onions: third valid", onion_v3_address_from_pubkey(pub, third));
    memset(pub, 4, sizeof(pub));
    APPCTX_CHECK("configured onions: fourth valid", onion_v3_address_from_pubkey(pub, fourth));
    chain_params_select(CHAIN_MAIN);
    struct chain_params params = *chain_params_get();
    memset(params.onionSeeds, 0, sizeof(params.onionSeeds));
    memset(params.onionSeedPorts, 0, sizeof(params.onionSeedPorts));
    struct connman cm;
    snprintf(params.onionSeeds[0], sizeof(params.onionSeeds[0]), "%s", first);
    snprintf(params.onionSeeds[1], sizeof(params.onionSeeds[1]), "%s", second);
    snprintf(params.onionSeeds[2], sizeof(params.onionSeeds[2]), "%s", third);
    snprintf(params.onionSeeds[3], sizeof(params.onionSeeds[3]), "%s", second);
    snprintf(params.onionSeeds[4], sizeof(params.onionSeeds[4]), "%s", fourth);
    snprintf(params.onionSeeds[5], sizeof(params.onionSeeds[5]), "%s", "invalid.onion");
    snprintf(params.onionSeeds[6], sizeof(params.onionSeeds[6]), "%s", third);
    params.onionSeedPorts[0] = 8033; params.onionSeedPorts[1] = 8033;
    params.onionSeedPorts[2] = 18033; params.onionSeedPorts[3] = 8033;
    params.onionSeedPorts[4] = 8055; params.onionSeedPorts[5] = 8033;
    params.onionSeedPorts[6] = 0;
    params.nOnionSeeds = 7;
    bool ok = seed_dir_init(&cm, &params);
    APPCTX_CHECK("configured onions: fixture initialized", ok);
    if (!ok) return failures + 1;
    netbase_set_onlynet_onion(false);
    APPCTX_CHECK("configured onions: non-onion mode unchanged",
                 connman_offer_configured_onions_for_test(&cm, first) == 0 && onlynet_addrman_count(&cm) == 0);
    netbase_set_onlynet_onion(true);
    params.nOnionSeeds = 0;
    APPCTX_CHECK("configured onions: empty list adds nothing",
                 connman_offer_configured_onions_for_test(&cm, NULL) == 0 && onlynet_addrman_count(&cm) == 0);
    params.nOnionSeeds = 7;
    APPCTX_CHECK("configured onions: unknown local identity admits endpoints",
                 connman_offer_configured_onions_for_test(&cm, NULL) > 0 && onlynet_addrman_count(&cm) == 3);
    struct net_addr local, other;
    bool parsed = net_addr_from_onion(first, &local) &&
                  net_addr_from_onion(third, &other);
    APPCTX_CHECK("configured onions: candidate hosts parse", parsed);
    APPCTX_CHECK("configured onions: unknown self does not block outbound",
                 parsed && !connman_addr_is_current_onion_for_test(&local, NULL));
    APPCTX_CHECK("configured onions: later known self is blocked",
                 parsed && connman_addr_is_current_onion_for_test(&local, first));
    APPCTX_CHECK("configured onions: another candidate remains eligible",
                 parsed && !connman_addr_is_current_onion_for_test(&other, first));
    connman_free(&cm);
    failures += test_configured_onion_known(&params, first, second, third, fourth);
    netbase_set_onlynet_onion(false);
    return failures;
}

static int test_meshvpn_auto_noise_default(void)
{
    int failures = 0;
    struct app_context ctx;
    bool show_metrics = false;

    /* Plain boot without -meshvpn leaves -noisetransport unset. */
    const char *plain_c[] = { "z23" };
    char *plain[] = { (char *)"z23" };
    ParseParameters(1, plain_c);
    app_context_defaults(&ctx);
    APPCTX_CHECK("meshvpn auto-noise: plain boot leaves -noisetransport unset",
                 args_parse_node_options(1, plain, &ctx, &show_metrics) == -1 &&
                 GetArg("-noisetransport", NULL) == NULL);

    /* -meshvpn=1 implies -noisetransport=1 when neither Noise flag was set. */
    const char *vpn_c[] = { "z23", "-meshvpn=1" };
    char *vpn[] = { (char *)"z23", (char *)"-meshvpn=1" };
    ParseParameters(2, vpn_c);
    app_context_defaults(&ctx);
    APPCTX_CHECK("meshvpn auto-noise: -meshvpn=1 implies -noisetransport=1",
                 args_parse_node_options(2, vpn, &ctx, &show_metrics) == -1 &&
                 GetBoolArg("-noisetransport", false));

    /* Explicit -noisetransport=0 / -nonoisetransport is preserved. */
    const char *off_c[] = { "z23", "-meshvpn=1", "-noisetransport=0" };
    char *off[] = { (char *)"z23", (char *)"-meshvpn=1",
                    (char *)"-noisetransport=0" };
    ParseParameters(3, off_c);
    app_context_defaults(&ctx);
    APPCTX_CHECK("meshvpn auto-noise: explicit -noisetransport=0 honored",
                 args_parse_node_options(3, off, &ctx, &show_metrics) == -1 &&
                 !GetBoolArg("-noisetransport", true));

    const char *no_c[] = { "z23", "-meshvpn=1", "-nonoisetransport" };
    char *no[] = { (char *)"z23", (char *)"-meshvpn=1",
                   (char *)"-nonoisetransport" };
    ParseParameters(3, no_c);
    app_context_defaults(&ctx);
    APPCTX_CHECK("meshvpn auto-noise: explicit -nonoisetransport honored",
                 args_parse_node_options(3, no, &ctx, &show_metrics) == -1 &&
                 !GetBoolArg("-noisetransport", true));

    /* Explicit deprecated -v2transport=0 is not overridden by -meshvpn=1. */
    const char *v2_c[] = { "z23", "-meshvpn=1", "-v2transport=0" };
    char *v2[] = { (char *)"z23", (char *)"-meshvpn=1",
                   (char *)"-v2transport=0" };
    ParseParameters(3, v2_c);
    app_context_defaults(&ctx);
    APPCTX_CHECK("meshvpn auto-noise: explicit -v2transport=0 not overridden",
                 args_parse_node_options(3, v2, &ctx, &show_metrics) == -1 &&
                 GetArg("-noisetransport", NULL) == NULL);

    ParseParameters(1, plain_c);
    return failures;
}

int test_app_context(void)
{
    int failures = 0;

    failures += app_context_check_defaults();
    failures += test_meshvpn_auto_noise_default();
    failures += app_context_check_profile_parse();
    failures += app_context_check_profile_names();
    failures += app_context_check_lane_parse();
    failures += app_context_check_lane_names();
    failures += app_context_check_zclassic_lean();
    failures += app_context_check_profile_surfaces();
    failures += test_runtime_profile_light_argv();
    failures += test_par_workers();
    failures += test_app_context_tor_policy();
    failures += test_nonmainnet_legacy_import_default();
    failures += test_network_selectors();
    failures += test_help_start_here_block();
    failures += test_help_prog_basename_slash();
    failures += test_help_prog_basename_bslash();
    failures += test_app_menu_plain_summaries();
    failures += test_onlynet_onion_args();
    failures += test_onlynet_onion_dial_and_seed_walk();
    failures += test_phone_node_arguments();
    failures += test_observation_switch();
    failures += test_onlynet_clearnet_leaks_closed();
    failures += test_observation_small_buffer();
    failures += test_onlynet_legacy_rpc();
    failures += test_configured_onion_seeds();
    failures += test_seed_directory_apply_guards();
    failures += test_seed_directory_apply_ip_rules();
    failures += test_seed_directory_apply_port_rules();
    failures += test_seed_directory_apply_records();

    return failures;
}
