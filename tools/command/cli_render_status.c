/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * purpose: render the bounded human status card from safe status facts.
 */

#include "command/cli_render.h"
#include "json/json.h"

#include <stdint.h>
#include <stdio.h>
#include <string.h>

struct status_card {
    char *out;
    size_t cap, len, width;
    bool ok;
};

struct status_label {
    const char *key, *label;
};

static const char *status_label(const struct status_label *labels, size_t n,
                                const char *key, const char *fallback)
{
    for (size_t i = 0; i < n; i++)
        if (strcmp(labels[i].key, key) == 0)
            return labels[i].label;
    return fallback;
}

static const char *status_text(const struct json_value *data, const char *key,
                               const char *fallback)
{
    const char *value = json_get_str(json_get(data, key));
    return value && *value ? value : fallback;
}

static const char *status_headline(const struct json_value *data,
                                  const char *reason)
{
    static const struct status_label syncing[] = {
        {"snapshot_receive", "Downloading fast-sync state bundle"},
        {"finding_peers", "Connecting to ZClassic peers"},
        {"idle", "Connecting to ZClassic peers"},
        {"headers_download", "Syncing block headers"},
        {"reorg", "Updating best chain tip"},
        {"reorg_recovery", "Updating best chain tip"},
    };
    static const struct status_label synced[] = {
        {"NO_SPENDABLE_BALANCE", "ZClassic node synced -- ready to receive"},
        {"WALLET_LOCKED", "ZClassic node synced -- wallet locked"},
        {"WALLET_PLAINTEXT", "ZClassic node synced -- encrypt wallet to continue"},
        {"ENCRYPTED_BACKUP_REQUIRED", "ZClassic node synced -- backup needed before sending"},
        {"WITNESS_RESCAN_REQUIRED", "ZClassic node synced -- refreshing shielded notes"},
    };
    if (strcmp(reason, "NODE_BUSY_GENERAL_RPC") == 0)
        return "ZClassic node is busy verifying blocks";
    if (strcmp(reason, "STATUS_SOURCE_UNAVAILABLE") == 0)
        return "ZClassic node status is unavailable";
    if (json_get_bool(json_get(data, "synced"))) {
        if (json_get_bool(json_get(data, "can_send")))
            return "ZClassic node synced and ready";
        return status_label(synced, sizeof(synced) / sizeof(synced[0]),
                            reason, NULL);
    }
    if (strcmp(reason, "NODE_NOT_READY") == 0 ||
        (json_get_bool(json_get(data, "node_healthy")) &&
         strcmp(reason, "NODE_TYPED_BLOCKER") != 0))
        return status_label(syncing, sizeof(syncing) / sizeof(syncing[0]),
                            status_text(data, "sync_state", ""),
                            "Syncing the ZClassic chain");
    return NULL;
}

static void status_put(struct status_card *card, const char *bytes, size_t n)
{
    if (n >= card->cap - card->len) {
        card->ok = false;
        return;
    }
    memcpy(card->out + card->len, bytes, n);
    card->len += n;
    card->out[card->len] = '\0';
}

static size_t status_break(const char *text, size_t width)
{
    for (size_t i = width; i > 0; i--)
        if (text[i] == ' ')
            return i;
    return width;
}

static char status_ascii(unsigned char c)
{
    return c >= 0x20 && c <= 0x7e && c != '{' && c != '}' ? (char)c : '?';
}

static void status_put_ascii_fit(struct status_card *card, const char *text,
                                 bool bold)
{
    while (*text) {
        size_t n = strlen(text);
        if (n > card->width)
            n = status_break(text, card->width);
        if (bold)
            status_put(card, "\033[1m", 4);
        for (size_t i = 0; i < n; i++) {
            char c = status_ascii((unsigned char)text[i]);
            status_put(card, &c, 1);
        }
        if (bold)
            status_put(card, "\033[0m", 4);
        status_put(card, "\n", 1);
        text += n;
        if (*text == ' ')
            text++;
    }
}

static int64_t status_int(const struct json_value *data, const char *key,
                          int64_t fallback)
{
    const struct json_value *v = json_get(data, key);
    return v && v->type == JSON_INT ? json_get_int(v) : fallback;
}

static void status_height(int64_t height, bool commas, char out[32])
{
    char digits[24];
    (void)snprintf(digits, sizeof(digits), "%lld", (long long)height);
    size_t len = strlen(digits), pos = 0;
    for (size_t i = 0; i < len; i++) {
        if (commas && i > 0 && (len - i) % 3 == 0)
            out[pos++] = ',';
        out[pos++] = digits[i];
    }
    out[pos] = '\0';
}

static void status_blocks(char *out, size_t cap, int64_t h, int64_t tip,
                          bool commas)
{
    char height[32], target[32];
    out[0] = '\0';
    if (h < 0)
        return;
    status_height(h, commas, height);
    if (tip >= 0) {
        status_height(tip, commas, target);
        (void)snprintf(out, cap, "block %s of %s", height, target);
    } else {
        (void)snprintf(out, cap, "block %s", height);
    }
}

static void status_progress(struct status_card *card, int units, size_t width,
                            const char *blocks)
{
    char bar[21], line[128];
    size_t filled = units < 0 ? 0 : (size_t)units * width / 1000;
    memset(bar, '#', filled);
    memset(bar + filled, '.', width - filled);
    bar[width] = '\0';
    if (units < 0)
        (void)snprintf(line, sizeof(line), "  sync      progress unknown");
    else
        (void)snprintf(line, sizeof(line), "  sync      [%s] %d.%d%%",
                       bar, units / 10, units % 10);
    status_put(card, line, strlen(line));
    if (*blocks) {
        status_put(card, "  ", 2);
        status_put(card, blocks, strlen(blocks));
    }
    status_put(card, "\n", 1);
}

static int status_progress_units(const struct json_value *data, int64_t h,
                                 int64_t tip)
{
    if (json_get_bool(json_get(data, "synced")))
        return 1000;
    if (h < 0 || tip <= 0)
        return -1;
    if (h >= tip)
        return 999;
    int units = (int)((double)h * 1000.0 / (double)tip);
    return units < 1000 ? units : 999;
}

static void status_sync(struct status_card *card, const struct json_value *data)
{
    int64_t h = status_int(data, "hstar", status_int(data, "tip_height", -1));
    int64_t tip = status_int(data, "header_height", -1);
    int64_t peer_best = status_int(data, "peer_best", -1);
    if (peer_best > tip)
        tip = peer_best;
    int units = status_progress_units(data, h, tip);
    char blocks[80];
    status_blocks(blocks, sizeof(blocks), h, tip, true);
    if (strlen(blocks) + 27 > card->width)
        status_blocks(blocks, sizeof(blocks), h, tip, false);
    size_t overhead = *blocks ? strlen(blocks) + 24 : 22;
    if (*blocks && units < 0)
        overhead += 6;
    if (overhead + 4 > card->width) {
        status_progress(card, units, 16, "");
        status_put_ascii_fit(card, blocks, false);
        return;
    }
    size_t width = card->width - overhead;
    status_progress(card, units, width < 20 ? width : 20, blocks);
}

static void status_network(struct status_card *card,
                           const struct json_value *data)
{
    static const struct status_label tor_labels[] = {
        {"ready", "Tor connected"}, {"bootstrapping", "Tor starting"},
        {"publishing", "Tor starting"}, {"disabled", "Tor off"},
        {"unavailable", "Tor unavailable"},
    };
    int64_t peers = status_int(data, "peer_count", -1);
    char line[96] = "  network   peer count unknown";
    if (peers == 0)
        (void)snprintf(line, sizeof(line), "  network   0 peers (searching)");
    if (peers > 0)
        (void)snprintf(line, sizeof(line), "  network   %lld peer%s connected",
                       (long long)peers, peers == 1 ? "" : "s");
    const char *state = status_text(data, "tor_state", "");
    const char *tor = status_label(tor_labels,
        sizeof(tor_labels) / sizeof(tor_labels[0]), state, NULL);
    if (strcmp(state, "ready") == 0 &&
        json_get_bool(json_get(data, "onion_service_ready")))
        tor = "Tor onion ready";
    if (tor) {
        size_t n = strlen(line);
        (void)snprintf(line + n, sizeof(line) - n, ", %s", tor);
    }
    status_put_ascii_fit(card, line, false);
}

static void status_money_row(struct status_card *card, const char *label,
                             int64_t zat, const char *suffix)
{
    uint64_t mag = zat < 0 ? (uint64_t)(-(zat + 1)) + 1u : (uint64_t)zat;
    char line[96];
    (void)snprintf(line, sizeof(line), "  %-10s%s%llu.%08llu ZCL %s",
                   label, zat < 0 ? "-" : "",
                   (unsigned long long)(mag / 100000000u),
                   (unsigned long long)(mag % 100000000u), suffix);
    status_put_ascii_fit(card, line, false);
}

static void status_wallet(struct status_card *card,
                          const struct json_value *data)
{
    const struct json_value *balance = json_get(data, "spendable_zat");
    int64_t pending = status_int(data, "pending_zat", 0);
    int64_t reserved = status_int(data, "reserved_zat", 0);
    if (balance && balance->type == JSON_INT)
        status_money_row(card, "balance", json_get_int(balance), "spendable");
    else
        status_put_ascii_fit(card, "  wallet    waiting for node sync", false);
    if (pending > 0)
        status_money_row(card, "pending", pending, "incoming");
    if (reserved > 0)
        status_money_row(card, "reserved", reserved, "in active plan");
}

static void status_next(struct status_card *card, const char *cmd)
{
    static const char safe[] =
        "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789 -=_./";
    if ((strcmp(cmd, "z23") != 0 && strncmp(cmd, "z23 ", 4) != 0) ||
        cmd[strspn(cmd, safe)] != '\0')
        cmd = "z23 core status brief";
    status_put(card, "next: ", 6);
    size_t remaining = card->width - 6;
    while (strlen(cmd) > remaining) {
        size_t n = status_break(cmd, remaining - 1);
        status_put(card, cmd, n);
        status_put(card, "\\\n", 2);
        cmd += n;
        remaining = card->width;
    }
    status_put(card, cmd, strlen(cmd));
    status_put(card, "\n", 1);
}

static const char *status_trust_blocker_copy(const struct json_value *data,
                                             const char *primary)
{
    if (!primary || !*primary)
        return NULL;
    bool is_bootstrap = strcmp(primary, "review_required_bootstrap_trust") == 0;
    bool is_bg = strncmp(primary, "bg_validation.", 14) == 0;
    if (!is_bootstrap && !is_bg)
        return NULL;
    const struct json_value *trust = json_get(data, "trust");
    const char *summary = trust && trust->type == JSON_OBJ
        ? status_text(trust, "summary", "") : "";
    if (*summary)
        return summary;
    return is_bootstrap
        ? "Fast-sync reached tip; full history check is not verified yet."
        : "Background history verification needs review.";
}

static void status_attention_summary(struct status_card *card,
                                     const struct json_value *data,
                                     const char *reason)
{
    static const struct status_label blocker_copy[] = {
        {"review_required_progress_store_busy",
         "Node storage is busy; wait a moment and check again."},
        {"utxo_apply.anchor_backfill_gap",
         "Shielded history backfill is incomplete and needs review."},
        {"utxo_apply.nullifier_backfill_gap",
         "Shielded history backfill is incomplete and needs review."},
    };
    if (strcmp(reason, "NODE_TYPED_BLOCKER") != 0) {
        status_put_ascii_fit(card, status_text(data, "summary", ""), false);
        return;
    }
    const char *primary = status_text(data, "primary_blocker", "");
    const char *friendly = status_trust_blocker_copy(data, primary);
    if (!friendly)
        friendly = status_label(blocker_copy,
            sizeof(blocker_copy) / sizeof(blocker_copy[0]), primary, NULL);
    if (friendly) {
        status_put_ascii_fit(card, friendly, false);
        return;
    }
    if (*primary && strcmp(primary, "none") != 0 &&
        strcmp(primary, "unknown") != 0) {
        char line[160];
        (void)snprintf(line, sizeof(line), "Active blocker: %s", primary);
        status_put_ascii_fit(card, line, false);
        return;
    }
    status_put_ascii_fit(card, status_text(data, "summary", ""), false);
}

static void status_verify(struct status_card *card,
                          const struct json_value *data)
{
    static const struct status_label states[] = {
        {"caught_up", "caught up"}, {"running", "verifying"},
        {"pending", "pending"}, {"paused", "paused"},
        {"incomplete", "incomplete"},
    };
    const struct json_value *trust = json_get(data, "trust");
    const struct json_value *hc = trust && trust->type == JSON_OBJ
        ? json_get(trust, "history_check") : NULL;
    if (!hc || hc->type != JSON_OBJ)
        return;
    const char *state = status_text(hc, "state", "");
    if (strcmp(state, "verified") == 0) {
        status_put_ascii_fit(card, "  verify    full history verified", false);
        return;
    }
    int64_t pct = status_int(hc, "percent", -1);
    if (pct < 0 || pct > 100)
        return;
    const char *label = status_label(states, sizeof(states) / sizeof(states[0]),
                                     state, NULL);
    char line[96];
    if (label)
        (void)snprintf(line, sizeof(line), "  verify    history check %lld%% (%s)",
                       (long long)pct, label);
    else
        (void)snprintf(line, sizeof(line), "  verify    history check %lld%%",
                       (long long)pct);
    status_put_ascii_fit(card, line, false);
}

size_t zcl_cli_render_status_card(const struct json_value *data,
                                  const struct zcl_cli_render_env *env,
                                  const char *no_node_headline,
                                  char *out, size_t cap)
{
    if (!data || !env || !out || cap == 0)
        return 0;
    size_t width = env->width >= 40 && env->width <= 240
        ? (size_t)env->width : 80;
    struct status_card card = {.out = out, .cap = cap, .width = width, .ok = true};
    const char *reason = status_text(data, "error_code", "");
    const char *headline = no_node_headline ? no_node_headline
                                           : status_headline(data, reason);
    status_put_ascii_fit(&card, headline ? headline : "ZClassic node needs attention",
                         env->ansi);
    if (!headline)
        status_attention_summary(&card, data, reason);
    status_sync(&card, data);
    status_verify(&card, data);
    status_network(&card, data);
    status_wallet(&card, data);
    status_next(&card, no_node_headline ? "z23" :
                status_text(data, "next_action", "z23 core status brief"));
    if (!card.ok) {
        out[0] = '\0';
        return 0;
    }
    return card.len;
}
