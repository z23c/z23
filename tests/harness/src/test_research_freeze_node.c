/* purpose: Exercise research rules on an isolated Ironwood node. */
/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "research_freeze_fixture.h"

#define RF_CHECK(x) do { if (!(x)) { \
    fprintf(stderr, "research_freeze_node:%d: %s\n", __LINE__, #x); return 1; \
} } while (0)

static int rf_refused_ballot_is_prompt(struct rf_fixture *f)
{
    RF_CHECK(rf_height(f, 119));
    long start = rnf_now_ms();
    f->mine_calls = 0;
    bool ok = rf_mine(f, 1, true);
    long elapsed = rnf_now_ms() - start;
    printf("refused ballot helper elapsed_ms=%ld reply=%s\n", elapsed, f->mine_error);
    RF_CHECK(!ok);
    RF_CHECK(strstr(f->mine_error, "Template height outside the pinned voting window"));
    RF_CHECK(elapsed >= 0 && elapsed < RNF_RECONCILE_MS / 20);
    RF_CHECK(rf_height(f, 119));
    RF_CHECK(f->mine_calls == 1);
    return 0;
}

/* Stop only this fixture's child, without allowing a clean SQLite shutdown. */
static bool rf_unclean_restart(struct rf_fixture *f)
{
    pid_t pid = f->node.node;
    if (pid <= 0 || kill(pid, SIGKILL) != 0) return false;
    int status = 0;
    pid_t reaped;
    do { reaped = waitpid(pid, &status, 0); } while (reaped < 0 && errno == EINTR);
    if (reaped != pid) return false;
    f->node.node = 0;
    rnf_signals_disarm();
    return WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL &&
        rf_start(f) && rf_ready(f);
}

static int rf_recover_ballot(struct rf_fixture *f, const char *cap, const char *freeze)
{
    const char *const tip[] = {"getbestblockhash", NULL};
    const char *const ballot[] = {"getballotstatus", NULL};
    char old_tip[128], old_ballot[RNF_RAW], raw[RNF_RAW];
    RF_CHECK(rf_rpc(f, tip, old_tip, sizeof(old_tip)) == 0);
    RF_CHECK(rf_rpc(f, ballot, old_ballot, sizeof(old_ballot)) == 0);
    RF_CHECK(rf_unclean_restart(f));
    RF_CHECK(rf_rpc(f, tip, raw, sizeof(raw)) == 0 && !strcmp(raw, old_tip));
    RF_CHECK(rf_rpc(f, ballot, raw, sizeof(raw)) == 0 && !strcmp(raw, old_ballot));
    struct json_value doc = {0};
    RF_CHECK(json_read(&doc, raw, strlen(raw)));
    const struct json_value *slots = json_get(&doc, "proposals");
    const char *first = json_get_str(json_get(json_at(slots, 0), "phase_of_next_block"));
    const char *second = json_get_str(json_get(json_at(slots, 1), "phase_of_next_block"));
    bool expected = first && second && !strcmp(first, cap) && !strcmp(second, freeze);
    json_free(&doc);
    RF_CHECK(expected);
    return 0;
}

static int rf_schedule(struct rf_fixture *f)
{
    RF_CHECK(rf_height(f, 0));
    RF_CHECK(rf_mine(f, 119, false));
    RF_CHECK(rf_height(f, 119));
    RF_CHECK(rf_refused_ballot_is_prompt(f) == 0);
    char raw[RNF_RAW], ballot[160];
    snprintf(ballot, sizeof(ballot), "{\"catalog\":\"%s\",\"slots\":[0,1]}", rf_digest);
    const char *const early[] = {"generatetoaddress", "1", f->address, ballot, NULL};
    RF_CHECK(rf_rpc(f, early, raw, sizeof(raw)) != 0);
    RF_CHECK(strstr(raw, "Template height outside the pinned voting window"));
    RF_CHECK(rf_height(f, 119));
    RF_CHECK(rf_mine(f, 1, false));
    for (int h = 121; h <= 140; ++h) {
        RF_CHECK(rf_mine(f, 1, h != 130));
        RF_CHECK(rf_height(f, h));
        RF_CHECK(rf_status(f, h, h - 120 - (h >= 130), h == 140 ? "locked_in" : "voting"));
    }
    RF_CHECK(rf_recover_ballot(f, "locked_in", "locked_in") == 0);
    RF_CHECK(rf_mine(f, 2, false));
    RF_CHECK(rf_height(f, 142));
    RF_CHECK(rf_recover_ballot(f, "active", "locked_in") == 0);
    RF_CHECK(rf_mine(f, 4, false));
    RF_CHECK(rf_height(f, 146));
    RF_CHECK(rf_status(f, 146, 19, "active"));
    return 0;
}

static int rf_mature_reward(struct rf_fixture *f)
{
    char raw[RNF_RAW], address[128], recipients[256];
    const char *const new_address[] = {"getnewaddress", NULL};
    RF_CHECK(rf_height(f, 0));
    RF_CHECK(rf_rpc(f, new_address, raw, sizeof(raw)) == 0);
    raw[strcspn(raw, "\r\n")] = 0;
    RF_CHECK(raw[0] && strlen(raw) < sizeof(address));
    strcpy(address, raw);
    snprintf(recipients, sizeof(recipients), "[{\"address\":\"%s\",\"amount\":1}]", address);
    const char *const send[] = {"z_sendmany", f->address, recipients, NULL};
    RF_CHECK(rf_mine(f, 100, false));
    RF_CHECK(rf_height(f, 100));
    int rc = rf_rpc(f, send, raw, sizeof(raw));
    printf("immature reward reply (rc=%d): %s\n", rc, raw);
    RF_CHECK(rc != 0);
    RF_CHECK(strstr(raw, "Insufficient funds"));
    RF_CHECK(rf_mine(f, 1, false));
    RF_CHECK(rf_height(f, 101));
    rc = rf_rpc(f, send, raw, sizeof(raw));
    printf("mature reward reply (rc=%d): %s\n", rc, raw);
    RF_CHECK(rc == 0);
    RF_CHECK(rf_mine(f, 1, false));
    RF_CHECK(rf_height(f, 102));
    const char *const balance[] = {"z_getbalance", address, NULL};
    RF_CHECK(rf_rpc(f, balance, raw, sizeof(raw)) == 0);
    RF_CHECK(rnf_zats(raw) == 100000000);
    return 0;
}

static int rf_deposit_before(struct rf_fixture *f)
{
    char raw[RNF_RAW], recipients[800];
    const char *const address[] = {"z_getnewaddress", "sapling", NULL};
    RF_CHECK(rf_height(f, 102));
    RF_CHECK(rf_rpc(f, address, raw, sizeof(raw)) == 0);
    raw[strcspn(raw, "\r\n")] = 0;
    RF_CHECK(raw[0] && strlen(raw) < sizeof(f->shielded));
    strcpy(f->shielded, raw);
    RF_CHECK(rf_rpc(f, address, raw, sizeof(raw)) == 0);
    raw[strcspn(raw, "\r\n")] = 0;
    RF_CHECK(raw[0] && strlen(raw) < sizeof(f->restart_shielded));
    strcpy(f->restart_shielded, raw);
    snprintf(recipients, sizeof(recipients),
             "[{\"address\":\"%s\",\"amount\":1},{\"address\":\"%s\",\"amount\":1}]",
             f->shielded, f->restart_shielded);
    const char *const send[] = {"z_sendmany", f->address, recipients, NULL};
    int rc = rf_rpc(f, send, raw, sizeof(raw));
    printf("pre-freeze deposit reply (rc=%d): %s\n", rc, raw);
    RF_CHECK(rc == 0);
    raw[strcspn(raw, "\r\n")] = 0;
    char txid[80];
    RF_CHECK(strlen(raw) == 64);
    strcpy(txid, raw);
    RF_CHECK(rf_mine(f, 1, false));
    const char *const get_tx[] = {"getrawtransaction", txid, NULL};
    RF_CHECK(rf_rpc(f, get_tx, raw, sizeof(raw)) == 0);
    raw[strcspn(raw, "\r\n")] = 0;
    RF_CHECK(raw[0] && strlen(raw) < sizeof(f->deposit_hex));
    strcpy(f->deposit_hex, raw);
    const char *const balance[] = {"z_getbalance", f->shielded, NULL};
    RF_CHECK(rf_rpc(f, balance, raw, sizeof(raw)) == 0);
    RF_CHECK(rnf_zats(raw) == 100000000);
    const char *const restart_balance[] = {"z_getbalance", f->restart_shielded, NULL};
    RF_CHECK(rf_rpc(f, restart_balance, raw, sizeof(raw)) == 0);
    RF_CHECK(rnf_zats(raw) == 100000000);
    return 0;
}

static int rf_activate(struct rf_fixture *f)
{
    RF_CHECK(rf_height(f, 103));
    RF_CHECK(rf_mine(f, 17, false));
    for (int h = 121; h <= 140; h++)
        RF_CHECK(rf_mine(f, 1, h != 130));
    RF_CHECK(rf_status(f, 140, 19, "locked_in"));
    RF_CHECK(rf_mine(f, 6, false));
    RF_CHECK(rf_height(f, 146));
    RF_CHECK(rf_status(f, 146, 19, "active"));
    return 0;
}

static int rf_refuse_send(struct rf_fixture *f, int height)
{
    char raw[RNF_RAW], before[RNF_RAW], recipients[400];
    const char *const pool[] = {"getrawmempool", NULL};
    RF_CHECK(rf_height(f, height));
    RF_CHECK(rf_status(f, height, 19, "active"));
    RF_CHECK(rf_rpc(f, pool, before, sizeof(before)) == 0);
    snprintf(recipients, sizeof(recipients), "[{\"address\":\"%s\",\"amount\":1}]", f->shielded);
    const char *const send[] = {"z_sendmany", f->address, recipients, NULL};
    int rc = rf_rpc(f, send, raw, sizeof(raw));
    printf("frozen send reply (rc=%d): %s\n", rc, raw);
    RF_CHECK(rc != 0 && strstr(raw, "research-deposit-freeze"));
    const char *const raw_send[] = {"sendrawtransaction", f->deposit_hex, NULL};
    rc = rf_rpc(f, raw_send, raw, sizeof(raw));
    printf("frozen raw-send reply (rc=%d): %s\n", rc, raw);
    RF_CHECK(rc != 0 && strstr(raw, "research-deposit-freeze"));
    RF_CHECK(rf_height(f, height));
    RF_CHECK(rf_rpc(f, pool, raw, sizeof(raw)) == 0 && !strcmp(before, raw));
    return 0;
}

static int rf_refuse_shield(struct rf_fixture *f)
{
    char raw[RNF_RAW], input[512], commit[4096], before[RNF_RAW];
    RF_CHECK(rf_height(f, 146));
    RF_CHECK(rf_status(f, 146, 19, "active"));
    const char *const pool[] = {"getrawmempool", NULL};
    RF_CHECK(rf_rpc(f, pool, before, sizeof(before)) == 0);
    snprintf(input, sizeof(input),
             "--input={\"wallet_scope\":\"dev\",\"from\":\"%s\",\"idempotency_key\":\"freeze-shield\"}",
             f->address);
    const char *const plan[] = {"core", "wallet", "shielded", "shield", input, NULL};
    RF_CHECK(rf_rpc(f, plan, raw, sizeof(raw)) == 0);
    struct json_value doc = {0};
    RF_CHECK(json_read(&doc, raw, strlen(raw)));
    const char *ci = rnf_str(&doc, "data.commit_input");
    RF_CHECK(ci[0] && strlen(ci) + 9 < sizeof(commit));
    snprintf(commit, sizeof(commit), "--input=%s", ci);
    json_free(&doc);
    const char *const execute[] = {"core", "wallet", "shielded", "shield", commit, NULL};
    int rc = rf_rpc(f, execute, raw, sizeof(raw));
    printf("frozen shield reply (rc=%d): %s\n", rc, raw);
    RF_CHECK(strstr(raw, "research-deposit-freeze"));
    RF_CHECK(rf_height(f, 146));
    RF_CHECK(rf_rpc(f, pool, raw, sizeof(raw)) == 0 && !strcmp(before, raw));
    return 0;
}

static int rf_withdraw(struct rf_fixture *f, int height, const char *source)
{
    char raw[RNF_RAW], recipients[256], txid[80], count[16];
    RF_CHECK(rf_height(f, height));
    RF_CHECK(rf_status(f, height, 19, "active"));
    snprintf(recipients, sizeof(recipients), "[{\"address\":\"%s\",\"amount\":0.25}]", f->address);
    const char *const send[] = {"z_sendmany", source, recipients, NULL};
    int rc = rf_rpc(f, send, raw, sizeof(raw));
    printf("frozen withdrawal reply (rc=%d): %s\n", rc, raw);
    RF_CHECK(rc == 0);
    raw[strcspn(raw, "\r\n")] = 0;
    RF_CHECK(strlen(raw) == 64);
    strcpy(txid, raw);
    RF_CHECK(rf_mine(f, 1, false));
    RF_CHECK(rf_height(f, height + 1));
    snprintf(count, sizeof(count), "%d", height + 1);
    const char *const hash[] = {"getblockhash", count, NULL};
    RF_CHECK(rf_rpc(f, hash, raw, sizeof(raw)) == 0);
    raw[strcspn(raw, "\r\n")] = 0;
    char blockhash[80];
    RF_CHECK(strlen(raw) == 64);
    strcpy(blockhash, raw);
    const char *const block[] = {"getblock", blockhash, NULL};
    RF_CHECK(rf_rpc(f, block, raw, sizeof(raw)) == 0 && strstr(raw, txid));
    return 0;
}

static int64_t rf_shielded_balance(struct rf_fixture *f, const char *address)
{
    char raw[128];
    const char *const cmd[] = {"z_getbalance", address, NULL};
    if (rf_rpc(f, cmd, raw, sizeof(raw)) != 0) return -1;
    return rnf_zats(raw);
}

/* The first note funded a confirmed withdrawal. The second is still spendable. */
static int rf_recover_funded_wallet(struct rf_fixture *f)
{
    int64_t spent_address = rf_shielded_balance(f, f->shielded);
    RF_CHECK(spent_address >= 0 && spent_address <= 75000000);
    RF_CHECK(rf_shielded_balance(f, f->restart_shielded) == 100000000);
    RF_CHECK(rf_recover_ballot(f, "active", "active") == 0);
    RF_CHECK(rf_shielded_balance(f, f->shielded) == spent_address);
    RF_CHECK(rf_shielded_balance(f, f->restart_shielded) == 100000000);
    return 0;
}

static int rf_restart(struct rf_fixture *f)
{
    RF_CHECK(rf_height(f, 147));
    RF_CHECK(rf_status(f, 147, 19, "active"));
    rnf_node_stop(&f->node);
    const char *step = !rf_start(f) ? "restart start" : rf_ready(f) ? NULL : "restart ready";
    if (step) fprintf(stderr, "research_freeze_node: setup step failed: %s\n", step);
    RF_CHECK(step == NULL);
    RF_CHECK(rf_refuse_send(f, 147) == 0);
    RF_CHECK(rf_withdraw(f, 147, f->restart_shielded) == 0);
    return 0;
}

static int rf_control(struct rf_fixture *f)
{
    char raw[RNF_RAW], shielded[256], recipients[400];
    RF_CHECK(rf_height(f, 0));
    RF_CHECK(rf_mine(f, 120, false));
    for (int h = 121; h <= 140; h++)
        RF_CHECK(rf_mine(f, 1, h != 130 && h != 131));
    RF_CHECK(rf_mine(f, 6, false));
    RF_CHECK(rf_height(f, 146));
    RF_CHECK(rf_status(f, 146, 18, "expired"));
    const char *const address[] = {"z_getnewaddress", "sapling", NULL};
    RF_CHECK(rf_rpc(f, address, raw, sizeof(raw)) == 0);
    raw[strcspn(raw, "\r\n")] = 0;
    RF_CHECK(raw[0] && strlen(raw) < sizeof(shielded));
    strcpy(shielded, raw);
    snprintf(recipients, sizeof(recipients), "[{\"address\":\"%s\",\"amount\":1}]", shielded);
    const char *const send[] = {"z_sendmany", f->address, recipients, NULL};
    int rc = rf_rpc(f, send, raw, sizeof(raw));
    printf("below-threshold deposit reply (rc=%d): %s\n", rc, raw);
    RF_CHECK(rc == 0);
    RF_CHECK(rf_mine(f, 1, false));
    RF_CHECK(rf_height(f, 147));
    const char *const balance[] = {"z_getbalance", shielded, NULL};
    RF_CHECK(rf_rpc(f, balance, raw, sizeof(raw)) == 0);
    RF_CHECK(rnf_zats(raw) == 100000000);
    return 0;
}

static int rf_wallet_journey(struct rf_fixture *f)
{
    RF_CHECK(rf_mature_reward(f) == 0);
    RF_CHECK(rf_deposit_before(f) == 0);
    RF_CHECK(rf_activate(f) == 0);
    RF_CHECK(rf_refuse_send(f, 146) == 0);
    RF_CHECK(rf_refuse_shield(f) == 0);
    RF_CHECK(rf_withdraw(f, 146, f->shielded) == 0);
    RF_CHECK(rf_recover_funded_wallet(f) == 0);
    RF_CHECK(rf_restart(f) == 0);
    return 0;
}

static int rf_run(int (*test)(struct rf_fixture *))
{
    struct rf_fixture f = {0};
    const char *step = rf_setup(&f);
    int failures = step != NULL;
    if (step) fprintf(stderr, "research_freeze_node: setup step failed: %s\n", step);
    if (!failures) failures = test(&f);
    if (failures && f.node.work[0]) rnf_log_tail(&f.node);
    rnf_cleanup(&f.node);
    return failures;
}

int test_research_freeze_node(void)
{
    if (rf_run(rf_schedule)) return 1;
    if (rf_run(rf_wallet_journey)) return 1;
    return rf_run(rf_control);
}
