/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * purpose: exercise the newcomer CLI and its status output contracts.
 */

#include "test/test_core.h"
#include "command/cli_render.h"
#include "command/native_command.h"
#include "config/command_catalog.h"
#include "controllers/rpc_client.h"
#include "json/json.h"
#include "kernel/command_registry.h"

/* UCRT has no setenv/unsetenv. _putenv_s copies, and an empty value drops it. */
static int oux_setenv(const char *k, const char *v)
{
#if defined(_WIN32)
    return _putenv_s(k, v) == 0 ? 0 : -1;
#else
    return setenv(k, v, 1);
#endif
}

static int oux_unsetenv(const char *k)
{
#if defined(_WIN32)
    return _putenv_s(k, "") == 0 ? 0 : -1;
#else
    return unsetenv(k);
#endif
}

enum fixture_state {
    FUNDED, UNREACHABLE, TYPED_BLOCKER, SYNCING, PERSISTENCE, MONEY_STALE,
    PLAINTEXT, NO_BACKUP, SPEND_POLICY, LOCKED, EMPTY, NO_PROVER,
    BAD_CHECKPOINT, NO_WITNESS, NO_MEMPOOL, BUSY, SNAPSHOT,
};

static enum fixture_state fixture;
static char datadir[512];

static const char *json_bool(bool value)
{
    return value ? "true" : "false";
}

static char *fixture_chain(void)
{
    if (fixture == BUSY)
        return strdup("{\"error\":{\"code\":-32098,"
                      "\"message\":\"did not answer within the deadline\"}}");
    if (fixture == UNREACHABLE)
        return NULL;
    bool behind = fixture == SYNCING || fixture == SNAPSHOT;
    char body[1024];
    (void)snprintf(body, sizeof(body),
        "{\"schema\":\"zcl.public_status.v2\",\"partial_result\":false,"
        "\"served_height\":1980120,\"served_height_known\":true,"
        "\"header_height\":%d,\"header_height_known\":true,"
        "\"peer_best_height\":%d,\"peer_best_height_known\":true,"
        "\"target_height\":%d,\"target_height_known\":true,"
        "\"gap\":%d,\"chain_evidence_consistent\":true,\"serving\":true,"
        "\"sync_state\":\"%s\",\"healthy\":%s,\"primary_blocker\":\"%s\","
        "\"tip_follow\":%s,\"wallet_view_ready\":true,"
        "\"wallet_spend_allowed\":%s,\"peers\":{\"total\":8},"
        "\"first_call\":{\"schema\":\"zcl.first_call_contract.v1\","
            "\"budget_ms\":250,\"partial_result\":false,\"budget_exceeded\":false},"
        "\"conditions\":{\"schema\":\"zcl.condition_engine_summary.v2\",\"active_count\":0},"
        "\"resources\":{\"schema\":\"zcl.node_resources.v1\",\"rss_mb\":64},"
        "\"reducer\":{\"tip_advance_age_seconds\":2},"
        "\"security_posture\":{\"schema\":\"zcl.security_posture.v1\","
            "\"anchor_backfill_gap\":false,\"nullifier_backfill_gap\":false}}",
        behind ? 3000000 : 1980120, behind ? 3173200 : 1980120,
        behind ? 3000000 : 1980120, behind ? 1019880 : 0,
        fixture == SNAPSHOT ? "snapshot_receive" : "blocks_download",
        json_bool(fixture != TYPED_BLOCKER),
        fixture == TYPED_BLOCKER ? "review_required_progress_store_busy" : "none",
        json_bool(!behind), json_bool(fixture != SPEND_POLICY));
    return strdup(body);
}

static char *fixture_money(void)
{
    int64_t funds = fixture == EMPTY ? 0 : 1234567890;
    char body[512];
    (void)snprintf(body, sizeof(body),
        "{\"ok\":true,\"snapshot\":{\"status\":\"%s\",\"complete\":true,"
        "\"confirmed_zat\":%lld,\"transparent_spendable_zat\":0,"
        "\"shielded_spendable_zat\":%lld,\"pending_zat\":10000000,"
        "\"encumbered_zat\":0,\"intent_reserved_zat\":10000000,"
        "\"agent_available_zat\":%lld}}",
        fixture == MONEY_STALE ? "STALE" : "CURRENT",
        (long long)funds, (long long)funds, (long long)funds);
    return strdup(body);
}

static char *fixture_wallet(void)
{
    char body[512];
    (void)snprintf(body, sizeof(body),
        "{\"persistence\":{\"healthy\":%s},"
        "\"lock\":{\"encrypted_at_rest\":%s,\"unlocked\":%s},"
        "\"sapling\":{\"prover_ready\":%s,\"checkpoint_healthy\":%s,"
        "\"witness_ready\":%s,\"witness_state\":\"ready\"}}",
        json_bool(fixture != PERSISTENCE), json_bool(fixture != PLAINTEXT),
        json_bool(fixture != LOCKED), json_bool(fixture != NO_PROVER),
        json_bool(fixture != BAD_CHECKPOINT), json_bool(fixture != NO_WITNESS));
    return strdup(body);
}

static char *fixture_rpc(const char *method, const char *params)
{
    (void)params;
    if (strcmp(method, "agent") == 0)
        return fixture_chain();
    if (strcmp(method, "dumpstate") == 0 && fixture == BUSY)
        return strdup("{\"schema\":\"zcl.status_frontdoor.v1\","
                      "\"provable_tip\":1980120,\"provable_tip_published\":true}");
    if (strcmp(method, "agentsession") == 0)
        return fixture_money();
    if (strcmp(method, "getwalletinfo") == 0)
        return fixture_wallet();
    if (strcmp(method, "walletbackupstatus") == 0)
        return strdup(fixture == NO_BACKUP ? "{}" :
               "{\"healthy\":true,\"encrypted_backup_available\":true}");
    if (strcmp(method, "getmempoolinfo") == 0 && fixture != NO_MEMPOOL)
        return strdup("{\"size\":0}");
    if (strcmp(method, "onionstatus") == 0)
        return strdup("{\"bootstrap_state\":\"ready\",\"tor_ready\":true,"
                      "\"onion_service_ready\":true,"
                      "\"onion_address\":\"private-fixture.invalid\"}");
    return strdup("null");
}

static bool capture_stdout(const char *root, const char *const *args, int nargs,
                           char *out, size_t cap)
{
    FILE *tmp = tmpfile();
    if (!tmp)
        return false;
    int fd = fileno(stdout);
    fflush(stdout);
    int saved = dup(fd);
    bool ok = saved >= 0 && dup2(fileno(tmp), fd) >= 0;
    if (ok) {
        zcl_native_render_reset_for_test();
        node_rpc_client_set_test_hook(fixture_rpc);
        (void)zcl_native_command_main(root, args, nargs, datadir, 0, CHAIN_MAIN, true);
        node_rpc_client_set_test_hook(NULL);
        zcl_native_render_reset_for_test();
        ok = fflush(stdout) == 0;
        ok = dup2(saved, fd) >= 0 && ok;
    }
    if (saved >= 0)
        close(saved);
    rewind(tmp);
    size_t n = fread(out, 1, cap - 1, tmp);
    out[n] = '\0';
    ok = ok && feof(tmp) && !ferror(tmp) && n > 0;
    fclose(tmp);
    return ok;
}

static bool human_output(const char *out)
{
    return *out && *out != '{' && *out != '[' &&
           !strstr(out, "\"schema\"") && !strstr(out, "\"data\"");
}

static bool strip_status_sgr(char *out, size_t width, bool allow_sgr)
{
    const unsigned char *src = (const unsigned char *)out;
    size_t column = 0;
    while (*src) {
        if (*src == 0x1b && allow_sgr) {
            if (*++src != '[')
                return false;
            src++;
            src += strspn((const char *)src, "0123456789;");
            if (*src++ != 'm')
                return false;
            continue;
        }
        if (*src == '\n')
            column = 0;
        else if (*src < 0x20 || *src > 0x7e || ++column > width)
            return false;
        *out++ = (char)*src++;
    }
    *out = '\0';
    return column == 0;
}

static bool status_jargon_free(const char *out)
{
    static const char *const banned[] = {
        "node=blocked", "wallet=not_ready", "hstar", "spendable_zat",
        "pending_zat", "reserved_zat", "STATUS_SOURCE_UNAVAILABLE",
        "NODE_NOT_READY", "NODE_TYPED_BLOCKER", "CUSTODY_SNAPSHOT_NOT_CURRENT",
        "WALLET_PERSISTENCE_UNHEALTHY", "WALLET_PLAINTEXT",
        "ENCRYPTED_BACKUP_REQUIRED", "NO_SPENDABLE_BALANCE", "NODE_BUSY_GENERAL_RPC",
        "onion_address", "private-fixture.invalid", "{", "}",
    };
    for (size_t i = 0; i < sizeof(banned) / sizeof(banned[0]); i++)
        if (strstr(out, banned[i]))
            return false;
    return true;
}

static bool valid_flag(const struct zcl_command_spec *spec, const char *flag)
{
    if (strncmp(flag, "--", 2) != 0)
        return false;
    flag += 2;
    if (strcmp(flag, "format=json") == 0 || strcmp(flag, "input=-") == 0 ||
        strcmp(flag, "brief") == 0 || strcmp(flag, "next") == 0 ||
        strcmp(flag, "json") == 0)
        return true;
    char key[64], canonical[64];
    size_t n = strcspn(flag, "=");
    if (n == 0 || n >= sizeof(key))
        return false;
    memcpy(key, flag, n);
    key[n] = '\0';
    return zcl_command_registry_input_key_canonical(spec, key, canonical,
                                                     sizeof(canonical));
}

static bool ready_command(char *command)
{
    if (strcmp(command, "z23") == 0)
        return true;
    if (strncmp(command, "z23 ", 4) != 0)
        return false;
    const char *words[16];
    size_t n = 0;
    char *word = strtok(command + 4, " ");
    while (word && (strncmp(word, "-datadir=", 9) == 0 ||
                    strncmp(word, "-rpcport=", 9) == 0))
        word = strtok(NULL, " ");
    while (word && n < sizeof(words) / sizeof(words[0])) {
        words[n++] = word;
        word = strtok(NULL, " ");
    }
    if (word || n == 0)
        return false;
    size_t used = 0;
    const struct zcl_command_spec *spec = zcl_command_registry_resolve_words(
        zcl_command_catalog(), words, n, &used, NULL, NULL, 0);
    if (!spec || spec->availability != ZCL_COMMAND_READY || used == 0)
        return false;
    for (size_t i = used; i < n; i++)
        if (!valid_flag(spec, words[i]))
            return false;
    return true;
}

static bool executable_next(const char *out)
{
    const char *next = strstr(out, "\nnext: ");
    if (!next)
        return false;
    next += strlen("\nnext: ");
    char cmd[512];
    size_t n = 0;
    while (*next && *next != '\n' && n + 1 < sizeof(cmd)) {
        if (next[0] == '\\' && next[1] == '\n')
            next += 2;
        else
            cmd[n++] = *next++;
    }
    cmd[n] = '\0';
    return next[0] == '\n' && next[1] == '\0' && ready_command(cmd);
}

struct journey_case {
    enum fixture_state state;
    const char *reason;
    const char *headline;
};

static const struct journey_case journeys[] = {
    {FUNDED, "NONE", "ZClassic node synced and ready"},
    {UNREACHABLE, "STATUS_SOURCE_UNAVAILABLE", "No node answered on 127.0.0.1:"},
    {TYPED_BLOCKER, "NODE_TYPED_BLOCKER", "ZClassic node needs attention"},
    {SYNCING, "NODE_NOT_READY", "Syncing the ZClassic chain"},
    {PERSISTENCE, "WALLET_PERSISTENCE_UNHEALTHY", "ZClassic node needs attention"},
    {MONEY_STALE, "CUSTODY_SNAPSHOT_NOT_CURRENT", "ZClassic node needs attention"},
    {PLAINTEXT, "WALLET_PLAINTEXT", "ZClassic node synced -- encrypt wallet to continue"},
    {NO_BACKUP, "ENCRYPTED_BACKUP_REQUIRED", "ZClassic node synced -- backup needed before sending"},
    {SPEND_POLICY, "WALLET_SPEND_POLICY_BLOCKED", "ZClassic node needs attention"},
    {LOCKED, "WALLET_LOCKED", "ZClassic node synced -- wallet locked"},
    {EMPTY, "NO_SPENDABLE_BALANCE", "ZClassic node synced -- ready to receive"},
    {NO_PROVER, "SAPLING_PROVER_NOT_READY", "ZClassic node needs attention"},
    {BAD_CHECKPOINT, "SAPLING_CHECKPOINT_UNHEALTHY", "ZClassic node needs attention"},
    {NO_WITNESS, "WITNESS_RESCAN_REQUIRED", "ZClassic node synced -- refreshing shielded notes"},
    {NO_MEMPOOL, "MEMPOOL_STATUS_UNAVAILABLE", "ZClassic node synced and ready"},
    {BUSY, "NODE_BUSY_GENERAL_RPC", "ZClassic node is busy verifying blocks"},
    {SNAPSHOT, "NODE_NOT_READY", "Downloading fast-sync state bundle"},
};

static bool render_mode(bool human, bool ansi, size_t width)
{
    return oux_setenv("ZCL_HUMAN", human ? "1" : "0") == 0 &&
           (ansi ? oux_unsetenv("NO_COLOR") : oux_setenv("NO_COLOR", "1")) == 0 &&
           oux_setenv("TERM", "xterm") == 0 &&
           oux_setenv("COLUMNS", width == 40 ? "40" : "80") == 0;
}

static bool journey_machine(const struct journey_case *c, char *expected,
                            size_t cap)
{
    static const char *const args[] = {"--format=json"};
    char raw[8192];
    if (!capture_stdout("status", args, 1, raw, sizeof(raw)))
        return false;
    struct json_value doc;
    bool parsed = json_read(&doc, raw, strlen(raw));
    const struct json_value *data = parsed ? json_get(&doc, "data") : NULL;
    const char *reason = data ? json_get_str(json_get(data, "error_code")) : NULL;
    bool ok = reason && strcmp(reason, c->reason) == 0 &&
              !strstr(raw, "onion_address") && !strstr(raw, "private-fixture.invalid");
    if (ok)
        zcl_native_status_journey_render(data, expected, cap);
    else
        fprintf(stderr, "onboarding fixture %s: %s\n", c->reason, raw);
    json_free(&doc);
    return ok;
}

static int test_journey_cases(void)
{
    int failures = 0;
    char out[8192], expected[1024];
    static const char *const brief[] = {"--brief"};
    for (size_t i = 0; i < sizeof(journeys) / sizeof(journeys[0]); i++) {
        const struct journey_case *c = &journeys[i];
        fixture = c->state;
        TEST(c->reason) {
            ASSERT(render_mode(false, false, 80));
            ASSERT(journey_machine(c, expected, sizeof(expected)));
            ASSERT(strlen(expected) + 1 < sizeof(expected));
            strcat(expected, "\n");
            ASSERT(capture_stdout("status", NULL, 0, out, sizeof(out)));
            ASSERT_STR_EQ(out, expected);
            ASSERT(capture_stdout("status", brief, 1, out, sizeof(out)));
            ASSERT_STR_EQ(out, expected);
            ASSERT(render_mode(true, false, 80));
            ASSERT(capture_stdout("status", NULL, 0, out, sizeof(out)));
            ASSERT(human_output(out));
            ASSERT(strip_status_sgr(out, 80, false));
            ASSERT(status_jargon_free(out));
            ASSERT(!c->headline || strncmp(out, c->headline, strlen(c->headline)) == 0);
            ASSERT(executable_next(out));
            PASS();
        } _test_next:;
    }
    return failures;
}

static int test_narrow_and_amounts(void)
{
    int failures = 0;
    char out[8192];
    TEST("status uses exact ZCL amounts and the observed peer tip") {
        ASSERT(render_mode(true, false, 80));
        fixture = FUNDED;
        ASSERT(capture_stdout("status", NULL, 0, out, sizeof(out)));
        ASSERT(strstr(out, "12.34567890 ZCL spendable"));
        ASSERT(strstr(out, "0.10000000 ZCL incoming"));
        ASSERT(strstr(out, "0.10000000 ZCL in active plan"));
        ASSERT(strstr(out, "8 peers connected, Tor onion ready"));
        ASSERT(strstr(out, "100.0%"));
        fixture = EMPTY;
        ASSERT(capture_stdout("status", NULL, 0, out, sizeof(out)));
        ASSERT(strstr(out, "0.00000000 ZCL spendable"));
        fixture = SYNCING;
        ASSERT(capture_stdout("status", NULL, 0, out, sizeof(out)));
        ASSERT(strstr(out, "62.4%  block 1,980,120 of 3,173,200"));
        PASS();
    }
    TEST("status ANSI is strictly SGR and narrow commands can be pasted") {
        ASSERT(render_mode(true, true, 40));
        fixture = PLAINTEXT;
        ASSERT(capture_stdout("status", NULL, 0, out, sizeof(out)));
        ASSERT(strstr(out, "\033["));
#ifndef _WIN32
        ASSERT(strstr(out, "\\\n"));
        ASSERT(strip_status_sgr(out, 40, true));
#else
        ASSERT(strip_status_sgr(out, 80, true));
#endif
        ASSERT(human_output(out));
        ASSERT(status_jargon_free(out));
        ASSERT(executable_next(out));
        PASS();
    } _test_next:;
    return failures;
}

static bool render_status_json(const char *json, size_t len,
                               size_t width, char *out, size_t cap)
{
    struct json_value doc;
    if (!json_read(&doc, json, len))
        return false;
    struct zcl_cli_render_env env = {.human = true, .ansi = false, .width = width};
    size_t n = zcl_cli_render_status_card(&doc, &env, NULL, out, cap);
    json_free(&doc);
    return n > 0;
}

static int test_attention_and_verify_rows(void)
{
    int failures = 0;
    char out[4096];
    TEST("bootstrap trust blocker shows plain-English summary and verify row") {
        static const char json[] =
            "{\"error_code\":\"NODE_TYPED_BLOCKER\",\"synced\":true,"
            "\"hstar\":3346934,\"header_height\":3346934,\"peer_count\":12,"
            "\"tor_state\":\"ready\",\"onion_service_ready\":true,"
            "\"spendable_zat\":0,\"primary_blocker\":\"review_required_bootstrap_trust\","
            "\"summary\":\"node is held by an authoritative typed blocker\","
            "\"next_action\":\"z23 core sync blockers\","
            "\"trust\":{\"summary\":\"Not ready yet. Chain history not verified on this device yet.\","
            "\"history_check\":{\"state\":\"caught_up\",\"percent\":99}}}";
        ASSERT(render_status_json(json, sizeof(json) - 1, 80, out, sizeof(out)));
        ASSERT(strncmp(out, "ZClassic node needs attention\n", 30) == 0);
        ASSERT(strstr(out, "Chain history not verified on this device yet.") != NULL);
        ASSERT(strstr(out, "authoritative typed blocker") == NULL);
        ASSERT(strstr(out, "  verify    history check 99% (caught up)\n") != NULL);
        ASSERT(strip_status_sgr(out, 80, false));
        ASSERT(status_jargon_free(out));
        ASSERT(render_status_json(json, sizeof(json) - 1, 40, out, sizeof(out)));
        ASSERT(strip_status_sgr(out, 40, false));
        PASS();
    }
    TEST("generic typed blocker names the blocker and verified history shows verified") {
        static const char json[] =
            "{\"error_code\":\"NODE_TYPED_BLOCKER\",\"synced\":true,"
            "\"hstar\":3346934,\"header_height\":3346934,\"peer_count\":6,"
            "\"spendable_zat\":0,\"primary_blocker\":\"storage.disk_low\","
            "\"summary\":\"node is held by an authoritative typed blocker\","
            "\"next_action\":\"z23 core sync blockers\","
            "\"trust\":{\"history_check\":{\"state\":\"verified\",\"percent\":100}}}";
        ASSERT(render_status_json(json, sizeof(json) - 1, 80, out, sizeof(out)));
        ASSERT(strstr(out, "Active blocker: storage.disk_low\n") != NULL);
        ASSERT(strstr(out, "  verify    full history verified\n") != NULL);
        ASSERT(strip_status_sgr(out, 80, false));
        ASSERT(status_jargon_free(out));
        PASS();
    } _test_next:;
    return failures;
}

static int test_frontdoors(void)
{
    static const struct {
        const char *root, *arg;
    } commands[] = {
        {"discover", "help"}, {"app", "list"}, {"join", NULL},
        {"wiki", NULL}, {"zcode", "guide"},
    };
    int failures = 0;
    char out[32768];
    fixture = FUNDED;
    for (size_t i = 0; i < sizeof(commands) / sizeof(commands[0]); i++) {
        TEST(commands[i].root) {
            ASSERT(render_mode(true, false, 80));
            ASSERT(capture_stdout(commands[i].root, &commands[i].arg,
                                  commands[i].arg ? 1 : 0, out, sizeof(out)));
            ASSERT(human_output(out));
            PASS();
        } _test_next:;
    }
    return failures;
}

int test_onboarding_ux(void)
{
    static const char *const keys[] = {"ZCL_HUMAN", "NO_COLOR", "TERM", "COLUMNS"};
    char *saved[sizeof(keys) / sizeof(keys[0])] = {0};
    size_t n = 0;
    for (; n < sizeof(keys) / sizeof(keys[0]); n++) {
        const char *value = getenv(keys[n]);
        if (value && !(saved[n] = strdup(value)))
            break;
    }
    int failures = 1;
    if (n == sizeof(keys) / sizeof(keys[0]) &&
        test_mkdtemp(datadir, sizeof(datadir), "onboarding-ux")) {
        failures = test_journey_cases() + test_narrow_and_amounts() +
                   test_attention_and_verify_rows() + test_frontdoors();
        if (test_rm_rf_recursive(datadir) != 0) {
            perror("onboarding UX fixture cleanup");
            failures++;
        }
    }
    for (size_t i = 0; i < n; i++) {
        int rc = saved[i] ? oux_setenv(keys[i], saved[i]) : oux_unsetenv(keys[i]);
        if (rc != 0)
            failures++;
        free(saved[i]);
    }
    return failures;
}
