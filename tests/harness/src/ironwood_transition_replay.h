/* purpose: Exercise isolated Ironwood ballot transitions and restart. */
/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#ifndef ZCL_IRONWOOD_TRANSITION_REPLAY_H
#define ZCL_IRONWOOD_TRANSITION_REPLAY_H
/* Isolated higher-work branch transition and restart. */
#include "base/hex.h"

static bool fork_address(struct rnf *n, char out[256])
{
    const char *const words[] = {"getnewaddress", NULL};
    return iw_clean_reply(iw_call(n, words)) && iw_scalar(out, 256);
}

static bool fork_mine(struct rnf *n, const char *address, int count, const char *slots)
{
    char amount[16], ballot[160];
    snprintf(amount, sizeof(amount), "%d", count);
    snprintf(ballot, sizeof(ballot), "{\"catalog\":\"%s\",\"slots\":[%s]}", IW_BALLOT, slots ? slots : "");
    const char *const words[] = {"generatetoaddress", amount, address, slots ? ballot : NULL, NULL};
    return iw_clean_reply(iw_call(n, words)) && iw_hashes((size_t)count);
}

static bool fork_batches(struct rnf *n, const char *address, int count, const char *slots)
{
    while (count > 0) {
        int batch = count > 10 ? 10 : count;
        if (!fork_mine(n, address, batch, slots)) return false;
        count -= batch;
    }
    return true;
}

static bool fork_hash(struct rnf *n, int height, char hash[80])
{
    char h[16];
    snprintf(h, sizeof(h), "%d", height);
    const char *const words[] = {"getblockhash", h, NULL};
    uint8_t bytes[32];
    return iw_clean_reply(iw_call(n, words)) && iw_scalar(hash, 80) &&
           zcl_hex_decode(hash, bytes, sizeof(bytes));
}

static bool fork_int(const struct json_value *obj, const char *key, int64_t value)
{
    const struct json_value *v = json_get(obj, key);
    return v && v->type == JSON_INT && json_get_int(v) == value;
}

static bool fork_status_window(const struct json_value *doc, int height)
{
    return doc->type == JSON_OBJ && fork_int(doc, "parent_height", height) &&
        fork_int(doc, "next_height", height + 1) && fork_int(doc, "start", 121) &&
        fork_int(doc, "window", 20) && fork_int(doc, "required_votes", 19);
}

static bool fork_status_identity(const struct json_value *doc, const char *tip)
{
    const struct json_value *bound = json_get(doc, "rules_bound");
    const char *hash = json_get_str(json_get(doc, "parent_hash"));
    const char *catalog = json_get_str(json_get(doc, "catalog"));
    return catalog && !strcmp(catalog, IW_BALLOT) && bound &&
        bound->type == JSON_BOOL && json_get_bool(bound) && hash && !strcmp(hash, tip);
}

static bool fork_status_slot(const struct json_value *p, const char *name, int height,
                             const char *tip, size_t i, int votes)
{
    const struct json_value *row = json_at(p, i);
    const char *phase = row ? json_get_str(json_get(row, "phase_of_next_block")) : NULL;
    const char *want = votes < 19 ? "expired" :
        height + 1 >= 143 + (int)i ? "active" : "locked_in";
    bool ok = row && row->type == JSON_OBJ && fork_int(row, "slot", (int64_t)i) &&
        fork_int(row, "activation", 143 + (int64_t)i) &&
        fork_int(row, "votes", votes) && phase && !strcmp(phase, want);
    if (ok) printf("STATUS node=%s parent=%d hash=%s next=%d slot=%zu votes=%d phase=%s\n",
                   name, height, tip, height + 1, i, votes, phase);
    return ok;
}

static bool fork_status(struct rnf *n, const char *name, int height,
                        const char *tip, int a, int b)
{
    const char *const words[] = {"getballotstatus", NULL};
    struct json_value doc = {0};
    int rc = iw_call(n, words);
    bool parsed = iw_clean_reply(rc) && json_read(&doc, iw.raw, strlen(iw.raw));
    const struct json_value *p = parsed ? json_get(&doc, "proposals") : NULL;
    bool ok = parsed && fork_status_window(&doc, height) &&
        fork_status_identity(&doc, tip) && p && p->type == JSON_ARR &&
        json_size(p) == 2 && fork_status_slot(p, name, height, tip, 0, a) &&
        fork_status_slot(p, name, height, tip, 1, b);
    if (!ok) fprintf(stderr, "bad ballot status node=%s rc=%d raw=%s\n", name, rc, iw.raw);
    json_free(&doc);
    return ok;
}

static bool fork_peer_direction(struct rnf *n, const char *address, bool prefix, bool inbound)
{
    const char *const words[] = {"getpeerinfo", NULL};
    struct json_value doc = {0};
    bool parsed = iw_clean_reply(iw_call(n, words)) && json_read(&doc, iw.raw, strlen(iw.raw));
    bool ok = parsed && doc.type == JSON_ARR && json_size(&doc) == 1;
    const struct json_value *row = ok ? json_at(&doc, 0) : NULL;
    const char *seen = row ? json_get_str(json_get(row, "addr")) : NULL;
    const struct json_value *direction = row ? json_get(row, "inbound") : NULL;
    ok = ok && seen && (prefix ? strncmp(seen, address, strlen(address)) == 0 :
                        strcmp(seen, address) == 0) && direction &&
         direction->type == JSON_BOOL && json_get_bool(direction) == inbound;
    json_free(&doc);
    return ok;
}

static bool fork_a_outbound(const char *peer)
{
    while (iw_remaining("reconnect peers", 1) > 0) {
        bool a = fork_peer_direction(&iw.miner, peer, false, false);
        bool b = fork_peer_direction(&iw.follower, "127.0.0.1:", true, true);
        if (a && b) return true;
        if (iw_remaining("reconnect peers", 1) > 0) rnf_sleep_ms(100);
    }
    return false;
}

static bool fork_isolated_once(struct rnf *n)
{
    const char *const peers[] = {"getpeerinfo", NULL};
    struct json_value doc = {0};
    bool parsed = iw_clean_reply(iw_call(n, peers)) && json_read(&doc, iw.raw, strlen(iw.raw));
    bool ok = parsed && doc.type == JSON_ARR && json_size(&doc) == 0;
    if (!ok) fprintf(stderr, "isolation failed: %s\n", iw.raw);
    json_free(&doc);
    return ok;
}

static bool fork_isolated(struct rnf *n)
{
    while (iw_remaining("peer disconnect", 1) > 0) {
        if (fork_isolated_once(n)) return true;
        rnf_sleep_ms(200);
    }
    return false;
}

static bool fork_work(struct rnf *n, char work[65])
{
    const char *const words[] = {"getblockchaininfo", NULL};
    struct json_value doc = {0};
    bool parsed = iw_clean_reply(iw_call(n, words)) && json_read(&doc, iw.raw, strlen(iw.raw));
    const char *s = parsed ? json_get_str(json_get(&doc, "chainwork")) : NULL;
    uint8_t bytes[32];
    bool ok = s && zcl_hex_decode(s, bytes, sizeof(bytes));
    if (ok) memcpy(work, s, 65);
    json_free(&doc);
    return ok;
}

static void fork_diagnostics(struct rnf *n, const char *name)
{
    int h = -1;
    char hash[80] = "unavailable";
    bool ok = iw_chain(n, &h, hash, sizeof(hash));
    fprintf(stderr, "LAST node=%s chain_ok=%d height=%d hash=%s\n", name, ok, h, hash);
    const char *const peers[] = {"getpeerinfo", NULL};
    int rc = iw_call(n, peers);
    fprintf(stderr, "LAST node=%s peers_rc=%d peers=%s\n", name, rc, iw.raw);
    const char *const status[] = {"getballotstatus", NULL};
    rc = iw_call(n, status);
    fprintf(stderr, "LAST node=%s ballot_rc=%d ballot=%s\n", name, rc, iw.raw);
}

struct fork_run {
    char addr_a[256], addr_b[256], h138[80], a138[80], b138[80];
    char a139[80], b139[80], atip[80], btip[80], peer[64];
    char awork[65], bwork[65];
    int height;
};

#define FORK_CHECK(x) do { if (!(x)) { fprintf(stderr, "FAIL line=%d: %s\n", __LINE__, #x); return false; } } while (0)
static bool fork_common(struct fork_run *run)
{
    FORK_CHECK(iw_prepare(&iw.miner, "fork_a") && iw_prepare(&iw.follower, "fork_b"));
    FORK_CHECK(iw_ports());
    FORK_CHECK(iw_start(&iw.miner, 0, &iw_miner_pid) && iw_wait_up(&iw.miner));
    FORK_CHECK(fork_address(&iw.miner, run->addr_a));
    FORK_CHECK(fork_batches(&iw.miner, run->addr_a, 120, NULL));
    FORK_CHECK(fork_batches(&iw.miner, run->addr_a, 18, "0,1"));
    FORK_CHECK(iw_chain(&iw.miner, &run->height, run->h138, sizeof(run->h138)) && run->height == 138);
    FORK_CHECK(iw_start(&iw.follower, iw.miner.port[0], &iw_follower_pid) && iw_wait_up(&iw.follower));
    iw_title_begin("shared-tip sync", 90000L);
    FORK_CHECK(iw_agree(138, run->h138));
    return true;
}

static bool fork_old_branch(struct fork_run *run)
{
    iw_title_begin("isolated branches", 900000L);
    FORK_CHECK(iw_stop(&iw.follower, &iw_follower_pid));
    /* A has no persistent connection to B. Require its peer table empty. */
    iw_title_begin("peer disconnect", 15000L);
    FORK_CHECK(fork_isolated(&iw.miner));
    iw_title_begin("isolated branches", 900000L);
    FORK_CHECK(fork_mine(&iw.miner, run->addr_a, 1, "0"));
    FORK_CHECK(fork_hash(&iw.miner, 138, run->a138) && fork_hash(&iw.miner, 139, run->a139));
    FORK_CHECK(fork_mine(&iw.miner, run->addr_a, 3, NULL));
    FORK_CHECK(iw_chain(&iw.miner, &run->height, run->atip, sizeof(run->atip)) && run->height == 142);
    FORK_CHECK(fork_status(&iw.miner, "A-old", 142, run->atip, 19, 18));
    return true;
}

static bool fork_new_branch(struct fork_run *run)
{
    /* Restart B with the dead sink, not A's port: no implicit reconnection. */
    FORK_CHECK(iw_start(&iw.follower, 0, &iw_follower_pid) && iw_wait_up(&iw.follower));
    FORK_CHECK(fork_isolated(&iw.follower) && fork_isolated(&iw.miner));
    FORK_CHECK(iw_chain(&iw.follower, &run->height, run->b138, sizeof(run->b138)) && run->height == 138 && !strcmp(run->b138, run->h138));
    FORK_CHECK(fork_address(&iw.follower, run->addr_b));
    FORK_CHECK(fork_mine(&iw.follower, run->addr_b, 1, "1"));
    FORK_CHECK(fork_hash(&iw.follower, 138, run->b138) && fork_hash(&iw.follower, 139, run->b139));
    FORK_CHECK(!strcmp(run->a138, run->h138) && !strcmp(run->b138, run->h138) && strcmp(run->a139, run->b139));
    printf("FORK parent138=%s A139=%s B139=%s\n", run->h138, run->a139, run->b139);
    FORK_CHECK(fork_mine(&iw.follower, run->addr_b, 4, NULL));
    FORK_CHECK(iw_chain(&iw.follower, &run->height, run->btip, sizeof(run->btip)) && run->height == 143);
    FORK_CHECK(fork_status(&iw.follower, "B", 143, run->btip, 18, 19));
    FORK_CHECK(fork_work(&iw.miner, run->awork) && fork_work(&iw.follower, run->bwork));
    printf("CHAINWORK A=%s B=%s\n", run->awork, run->bwork);
    FORK_CHECK(strcmp(run->bwork, run->awork) > 0);
    return true;
}

static bool fork_reconnect(struct fork_run *run)
{
    snprintf(run->peer, sizeof(run->peer), "127.0.0.1:%u", iw.follower.port[0]);
    const char *const connect[] = {"addnode", run->peer, "onetry", NULL};
    FORK_CHECK(iw_clean_reply(iw_call(&iw.miner, connect)));
    iw_title_begin("post-reconnect convergence", 90000L);
    FORK_CHECK(fork_a_outbound(run->peer));
    FORK_CHECK(iw_agree(143, run->btip));
    FORK_CHECK(fork_status(&iw.miner, "A-reorg", 143, run->btip, 18, 19));
    FORK_CHECK(fork_status(&iw.follower, "B-winner", 143, run->btip, 18, 19));
    return true;
}

static bool fork_restart_nodes(struct fork_run *run)
{
    iw_title_begin("restart", 90000L);
    FORK_CHECK(iw_stop(&iw.follower, &iw_follower_pid) && iw_stop(&iw.miner, &iw_miner_pid));
    FORK_CHECK(iw_start(&iw.miner, 0, &iw_miner_pid) && iw_wait_up(&iw.miner));
    FORK_CHECK(iw_start(&iw.follower, 0, &iw_follower_pid) && iw_wait_up(&iw.follower));
    FORK_CHECK(fork_isolated(&iw.miner) && fork_isolated(&iw.follower));
    FORK_CHECK(iw_agree(143, run->btip));
    FORK_CHECK(fork_status(&iw.miner, "A-restart", 143, run->btip, 18, 19));
    FORK_CHECK(fork_status(&iw.follower, "B-restart", 143, run->btip, 18, 19));
    return true;
}

#undef FORK_CHECK
static int ironwood_fork_restart(void)
{
    struct fork_run run = {0};
    memset(&iw, 0, sizeof(iw));
    iw.research = true;
    iw_arm();
    iw_title_begin("branch switch", 1800000L);
    if (!fork_common(&run) || !fork_old_branch(&run) || !fork_new_branch(&run) ||
        !fork_reconnect(&run) || !fork_restart_nodes(&run)) goto fail;
    iw_cleanup();
    if (iw_cleanup_failed) return 1;
    puts("PASS: higher-work branch ballot switch survives restart");
    return 0;
fail:
    /* Give diagnostics a fresh, bounded interval even if the experiment timed out. */
    iw_title_begin("failure diagnostics", 30000L);
    iw_title_begin("A diagnostics", 15000L);
    if (iw.miner.node > 0) fork_diagnostics(&iw.miner, "A");
    iw_title_begin("B diagnostics", 15000L);
    if (iw.follower.node > 0) fork_diagnostics(&iw.follower, "B");
    if (iw.miner.work[0]) rnf_log_tail(&iw.miner);
    if (iw.follower.work[0]) rnf_log_tail(&iw.follower);
    iw_cleanup();
    return 1;
}

static bool mixed_restart_check(int height, int a, int b)
{
    char before[80], after[80];
    int seen = -1;
    if (!iw_chain(&iw.miner, &seen, before, sizeof(before)) || seen != height ||
        !fork_status(&iw.miner, "mixed-before", height, before, a, b)) return false;
    /* real-clock: bound shutdown and restart through the shared iw deadline. */
    iw_title_begin("mixed restart", 90000L);
    if (!iw_stop(&iw.miner, &iw_miner_pid) ||
        !iw_start(&iw.miner, 0, &iw_miner_pid) || !iw_wait_up(&iw.miner) ||
        !iw_chain(&iw.miner, &seen, after, sizeof(after))) return false;
    return seen == height && !strcmp(before, after) &&
           fork_status(&iw.miner, "mixed-after", height, after, a, b);
}

static bool mixed_blocks(const char *address, int a)
{
    if (!fork_batches(&iw.miner, address, 120, NULL)) return false;
    if (!fork_batches(&iw.miner, address, 18, "0,1")) return false;
    if (!fork_mine(&iw.miner, address, 1, a == 19 ? "0" : "1")) return false;
    return fork_mine(&iw.miner, address, 3, NULL);
}

static bool mixed_history(int a, int b)
{
    memset(&iw, 0, sizeof(iw));
    iw.research = true;
    iw_arm();
    /* real-clock: bound all fixture startup and initial mining. */
    iw_title_begin("mixed setup and voting", 900000L);
    char address[256];
    const char *step = "prepare";
    if (!iw_prepare(&iw.miner, "ironwood_mixed") || !iw_ports()) goto failed;
    step = "start";
    if (!iw_start(&iw.miner, 0, &iw_miner_pid) || !iw_wait_up(&iw.miner)) goto failed;
    step = "address";
    if (!fork_address(&iw.miner, address)) goto failed;
    step = "voting and first boundary";
    if (!mixed_blocks(address, a)) goto failed;
    step = "first restart";
    if (!mixed_restart_check(142, a, b)) goto failed;
    iw_title_begin("mixed next block", 90000L);
    step = "second boundary";
    if (!fork_mine(&iw.miner, address, 1, NULL)) goto failed;
    step = "second restart";
    if (!mixed_restart_check(143, a, b)) goto failed;
    iw_cleanup();
    return !iw_cleanup_failed && !iw_interrupted;
failed:
    fprintf(stderr, "mixed votes=%d/%d failed stage=%s last_height=%d last_hash=%s\n",
            a, b, step, iw_last_height, iw_last_hash);
    iw_title_begin("mixed failure diagnostics", 15000L);
    if (iw.miner.node > 0) fork_diagnostics(&iw.miner, "mixed");
    if (iw.miner.work[0]) rnf_log_tail(&iw.miner);
    iw_cleanup();
    return false;
}

static int ironwood_mixed_restart(void)
{
    if (!mixed_history(19, 18) || !mixed_history(18, 19)) return 1;
    return 0;
}
#endif
