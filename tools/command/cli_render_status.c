/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * purpose: render the bounded human status, sync status and blockers
 * cards from safe status facts.
 */

#include "command/cli_render.h"
#include "command/cli_render_priv.h"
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

/* Clickable web Explorer URL the running node advertises. Local or public,
 * https only: anything absent, empty or plain http is omitted so the row
 * never shows a link the browser would warn about. */
static void status_web(struct status_card *card, const struct json_value *data)
{
    const char *url = status_text(data, "explorer_url", "");
    if (!url || !*url || strncmp(url, "https://", 8) != 0)
        return;
    char line[288];
    (void)snprintf(line, sizeof(line), "  web       %s", url);
    status_put_ascii_fit(card, line, false);
}

/* ── zcl.blockers.v1 human card ────────────────────────────────────── */

/* Same optional-service rule as status_blocker_is_optional_service() in
 * engine/controllers/src/status_native_helpers.c: an entry whose owner is
 * an optional room, or whose id starts "<room>.", is a notice about an
 * optional service, not a core chain or node health blocker. This file
 * links standalone (CAP_NONE, cli_render_env.exe) and cannot include the
 * controllers header, so the rule is mirrored here; keep the two name
 * lists identical to that function or the core/optional partition
 * drifts. The body is written in this file's own shape on purpose — the
 * capability inventory counts copied bodies as duplicates. */
static bool blocker_is_optional_service(const struct json_value *entry)
{
    static const char *const k_opt_owners[] = {
        "bg_validation", "bundle_exporter", "catalog_completeness",
        "commons", "explorer", "fleet", "market", "messaging", "naming",
        "op_return_index", "package_host", "zcode_dht",
    };
    static const char *const k_opt_prefixes[] = {
        "bg_validation", "bundle_exporter", "catalog", "commons",
        "explorer", "fleet", "market", "messaging", "naming",
        "op_return_index", "package_host", "zcode_dht",
    };
    if (!entry || entry->type != JSON_OBJ)
        return false;
    const char *owner = json_get_str(json_get(entry, "owner"));
    const char *id = json_get_str(json_get(entry, "id"));
    for (size_t i = 0; i < sizeof(k_opt_owners) / sizeof(*k_opt_owners);
         i++)
        if (owner[0] && strcmp(owner, k_opt_owners[i]) == 0)
            return true;
    for (size_t i = 0; i < sizeof(k_opt_prefixes) / sizeof(*k_opt_prefixes);
         i++) {
        size_t len = strlen(k_opt_prefixes[i]);
        if (id[0] && strncmp(id, k_opt_prefixes[i], len) == 0 &&
            id[len] == '.')
            return true;
    }
    return false;
}

/* age_us in plain units: "<1s", seconds, minutes, hours, days. */
static void blockers_age(char *out, size_t cap, int64_t age_us)
{
    if (age_us < 1000000)
        (void)snprintf(out, cap, "<1s");
    else if (age_us < 60LL * 1000000LL)
        (void)snprintf(out, cap, "%llds",
                       (long long)(age_us / 1000000LL));
    else if (age_us < 3600LL * 1000000LL)
        (void)snprintf(out, cap, "%lldm",
                       (long long)(age_us / 60000000LL));
    else if (age_us < 86400LL * 1000000LL)
        (void)snprintf(out, cap, "%lldh",
                       (long long)(age_us / 3600000000LL));
    else
        (void)snprintf(out, cap, "%lldd",
                       (long long)(age_us / 86400000000LL));
}

/* The " (<class>, <age>)" row tail; empty when both are missing. */
static void blockers_tail(char *out, size_t cap, const char *cls,
                          const char *age)
{
    if (cls[0] && age[0])
        (void)snprintf(out, cap, " (%s, %s)", cls, age);
    else if (cls[0])
        (void)snprintf(out, cap, " (%s)", cls);
    else if (age[0])
        (void)snprintf(out, cap, " (%s)", age);
    else
        out[0] = '\0';
}

/* The reason under its row: space-trimmed, indented four spaces, wrapped
 * to the card width and sanitized to printable ASCII. */
static void blockers_reason(struct status_card *card, const char *reason)
{
    if (!reason || !reason[0])
        return;
    while (*reason == ' ' || *reason == '\t')
        reason++;
    size_t len = strlen(reason);
    while (len > 0 && (reason[len - 1] == ' ' || reason[len - 1] == '\t'))
        len--;
    if (len == 0)
        return;
    char text[240];
    if (len > sizeof(text) - 5)
        len = sizeof(text) - 5;
    (void)snprintf(text, sizeof(text), "    %.*s", (int)len, reason);
    status_put_ascii_fit(card, text, false);
}

/* One blocker row: the tag, id, class and human age, then the reason. */
static void blockers_row(struct status_card *card, const struct json_value *row)
{
    const struct json_value *age_us = json_get(row, "age_us");
    bool has_age = age_us && age_us->type == JSON_INT &&
                   json_get_int(age_us) >= 0;
    char age[24];
    char tail[96];
    char line[160];
    if (has_age)
        blockers_age(age, sizeof(age), json_get_int(age_us));
    else
        age[0] = '\0';
    blockers_tail(tail, sizeof(tail), status_text(row, "class", ""), age);
    (void)snprintf(line, sizeof(line), "  [%s] %s%s",
                   blocker_is_optional_service(row) ? "optional" : "core",
                   status_text(row, "id", "?"), tail);
    status_put_ascii_fit(card, line, false);
    blockers_reason(card, status_text(row, "reason", ""));
}

/* Whole registry rows the zcl.blockers.v1 list itself left out. */
static size_t blockers_omitted(const struct json_value *data)
{
    const struct json_value *v = json_get(data, "blockers_omitted");
    return v && v->type == JSON_INT && v->val.i > 0 ? (size_t)v->val.i : 0;
}

/* The no-active-blockers card. */
static void blockers_card_none(struct status_card *card,
                               const struct zcl_cli_render_env *env)
{
    status_put_ascii_fit(card, "Node blockers: none active", env->ansi);
    status_put_ascii_fit(card, "Core chain sync and services are clear.",
                         false);
    status_next(card, "z23 status");
}

/* The active-blockers card: partition, up to eight rows, the more footer. */
static void blockers_card_list(struct status_card *card,
                               const struct zcl_cli_render_env *env,
                               const struct json_value *data,
                               const struct json_value *items, size_t total,
                               int64_t active)
{
    int64_t core = 0, optional = 0;
    for (size_t i = 0; i < total; i++) {
        if (blocker_is_optional_service(json_at(items, i)))
            optional++;
        else
            core++;
    }
    char head[96];
    (void)snprintf(head, sizeof(head),
                   "Node blockers (%lld active: %lld core, %lld optional)",
                   (long long)active, (long long)core, (long long)optional);
    status_put_ascii_fit(card, head, env->ansi);
    status_put_ascii_fit(card, core == 0
                         ? "Core chain sync is clear; only optional services "
                           "have notices."
                         : "Core chain or node health needs attention.",
                         false);
    size_t shown = total > 8 ? 8 : total;
    for (size_t i = 0; i < shown; i++)
        blockers_row(card, json_at(items, i));
    size_t more = total - shown + blockers_omitted(data);
    if (more > 0) {
        char foot[96];
        (void)snprintf(foot, sizeof(foot),
                       "  ... and %zu more (run z23 core sync blockers "
                       "--json)", more);
        status_put_ascii_fit(card, foot, false);
    }
    status_next(card, "z23 explain blockers");
}

/* The data object of a zcl.blockers.v1 result envelope, or NULL for any
 * other shape. */
static const struct json_value *blockers_doc(const struct json_value *root)
{
    if (!root || root->type != JSON_OBJ)
        return NULL;
    const char *schema = json_get_str(json_get(root, "data_schema"));
    if (strcmp(schema, "zcl.blockers.v1") != 0)
        return NULL;
    const struct json_value *data = json_get(root, "data");
    if (!data || data->type != JSON_OBJ)
        return NULL;
    return data;
}

size_t zcl_cli_render_blockers(const struct json_value *root,
                               const struct zcl_cli_render_env *env,
                               char *out, size_t cap)
{
    if (!env || !env->human || !out || cap == 0)
        return 0;
    const struct json_value *data = blockers_doc(root);
    if (!data)
        return 0;
    const struct json_value *items = json_get(data, "blockers");
    size_t total = items && items->type == JSON_ARR
        ? items->num_children : 0;
    int64_t active = status_int(data, "active_count", (int64_t)total);
    size_t width = env->width >= 40 && env->width <= 240
        ? (size_t)env->width : 80;
    struct status_card card = {.out = out, .cap = cap, .width = width, .ok = true};
    out[0] = '\0';
    if (active <= 0 || total == 0)
        blockers_card_none(&card, env);
    else
        blockers_card_list(&card, env, data, items, total, active);
    if (!card.ok) {
        out[0] = '\0';
        return 0;
    }
    return card.len;
}

/* ── zcl.sync_status.v1 human card ─────────────────────────────────── */

/* The plain-English phrase for a state name: the label table first,
 * then '_' turned to ' ' for any state the table has not met yet.
 * Writes the phrase into the caller's buffer and returns it so it can
 * be spliced into a headline. A NULL table uses the fallback alone. */
static const char *status_state_phrase(char *phrase, size_t cap,
                                       const struct status_label labels[],
                                       size_t nlabels, const char *state)
{
    if (!state || !*state)
        state = "unknown";
    const char *mapped = status_label(labels, nlabels, state, NULL);
    if (mapped) {
        (void)snprintf(phrase, cap, "%s", mapped);
        return phrase;
    }
    size_t w = 0;
    while (state[w] != '\0' && w + 1 < cap) {
        phrase[w] = state[w] == '_' ? ' '
            : status_ascii((unsigned char)state[w]);
        w++;
    }
    phrase[w] = '\0';
    return phrase;
}

/* The plain-English phase for a sync state name, mapped through the
 * sync table (see status_state_phrase). */
static const char *sync_state_phrase(char *phrase, size_t cap,
                                     const char *state)
{
    static const struct status_label known[] = {
        {"idle", "waiting"},
        {"finding_peers", "finding peers"},
        {"headers_download", "downloading headers"},
        {"headers_sync", "downloading headers"},
        {"blocks_download", "syncing blocks"},
        {"blocks_sync", "syncing blocks"},
        {"syncing", "syncing blocks"},
        {"connecting_blocks", "verifying blocks"},
        {"catching_up", "catching up"},
        {"stalled", "stalled"},
        {"reorg", "updating best chain"},
        {"reorg_recovery", "recovering from a reorg"},
        {"snapshot_receive", "receiving fast-sync snapshot"},
        {"failed", "failed"},
    };
    return status_state_phrase(phrase, cap, known,
                               sizeof(known) / sizeof(known[0]), state);
}

/* "  integrity  ok (reconcile_required, degraded)": the verdict with the
 * recovery action and the degraded tag, then the reason wrapped under
 * the row. The raw facts a node operator wants (state_id, raw unix
 * timestamps, the _page descriptor) are not everyday-user copy and never
 * reach this card. */
static void sync_integrity_row(struct status_card *card,
                               const struct json_value *integ)
{
    const char *verdict = status_text(integ, "verdict", "unknown");
    const char *action = status_text(integ, "action", "");
    bool flagged = json_get_bool(json_get(integ, "degraded")) ||
                   json_get_bool(json_get(integ, "unsafe_override"));
    char tail[40] = "";
    if (*action != '\0' && strcmp(action, "none") != 0)
        (void)snprintf(tail, sizeof(tail), "%s", action);
    if (flagged)
        (void)snprintf(tail + strlen(tail), sizeof(tail) - strlen(tail),
                       "%sdegraded", tail[0] != '\0' ? ", " : "");
    char row[112];
    if (tail[0] != '\0')
        (void)snprintf(row, sizeof(row), "  integrity  %s (%s)", verdict,
                       tail);
    else
        (void)snprintf(row, sizeof(row), "  integrity  %s", verdict);
    status_put_ascii_fit(card, row, false);
    blockers_reason(card, status_text(integ, "reason", ""));
}

/* The UTXO replay row, shown only while a replay is actually running so
 * a quiet replay adds no noise to the card. */
static void sync_replay_row(struct status_card *card,
                            const struct json_value *data)
{
    if (!json_get_bool(json_get(data, "utxo_replay_active")))
        return;
    char row[64];
    (void)snprintf(row, sizeof(row), "  replay     active at height %lld",
                   (long long)status_int(data, "utxo_replay_height", 0));
    status_put_ascii_fit(card, row, false);
}

/* The whole card: one bold headline naming the phase in plain English,
 * the integrity and replay rows, one next command. Caught up at tip with
 * nothing degraded points at the friendly status card; anything else
 * points at the blockers that explain why. */
static void sync_card(struct status_card *card,
                      const struct zcl_cli_render_env *env,
                      const struct json_value *data)
{
    const struct json_value *integ = json_get(data, "block_index_integrity");
    bool tracked = integ && integ->type == JSON_OBJ;
    bool degraded = tracked &&
                    (json_get_bool(json_get(integ, "degraded")) ||
                     json_get_bool(json_get(integ, "unsafe_override")));
    const char *state = status_text(data, "state", "unknown");
    bool at_tip = strcmp(state, "at_tip") == 0;

    char phrase[64], line[96];
    const char *phase = at_tip
        ? (degraded ? "at tip (integrity degraded)" : "caught up (at tip)")
        : sync_state_phrase(phrase, sizeof(phrase), state);
    (void)snprintf(line, sizeof(line), "Chain sync: %s", phase);
    status_put_ascii_fit(card, line, env->ansi);
    if (tracked)
        sync_integrity_row(card, integ);
    sync_replay_row(card, data);
    status_next(card, at_tip && !degraded ? "z23 status"
                                          : "z23 core sync blockers");
}

/* Shared entry for the schema-keyed status cards: machines, wrong
 * schemas, non-object data and short buffers get 0 without touching
 * out (the canonical JSON stays the caller's answer); a human TTY gets
 * the built card, cleared to 0 again if it did not fit. */
static size_t status_schema_card(const struct json_value *root,
                                 const struct zcl_cli_render_env *env,
                                 char *out, size_t cap, const char *schema,
                                 void (*build)(struct status_card *,
                                               const struct zcl_cli_render_env *,
                                               const struct json_value *))
{
    if (!env || !env->human || !out || cap == 0)
        return 0;
    const struct json_value *data = root && root->type == JSON_OBJ
        ? json_get(root, "data") : NULL;
    if (!data || data->type != JSON_OBJ ||
        strcmp(json_get_str(json_get(root, "data_schema")), schema) != 0)
        return 0;
    size_t width = env->width >= 40 && env->width <= 240
        ? (size_t)env->width : 80;
    struct status_card card = {.out = out, .cap = cap, .width = width,
                               .ok = true};
    out[0] = '\0';
    build(&card, env, data);
    if (!card.ok) {
        out[0] = '\0';
        return 0;
    }
    return card.len;
}

size_t zcl_cli_render_sync_status(const struct json_value *root,
                                  const struct zcl_cli_render_env *env,
                                  char *out, size_t cap)
{
    return status_schema_card(root, env, out, cap, "zcl.sync_status.v1",
                              sync_card);
}

/* ── zcl.validation_status.v1 human card ──────────────────────────── */

/* The walk state in plain English. This schema's states are already
 * words, so no table is needed: only '_' becomes ' '
 * (not_initialized -> not initialized). */
static const char *validation_state_phrase(char *phrase, size_t cap,
                                           const char *state)
{
    return status_state_phrase(phrase, cap, NULL, 0, state);
}

/* percent_x10 clamped to 0..1000, so a corrupt or lying counter can
 * never push the card past 100.0%. */
static int validation_percent(const struct json_value *data)
{
    int64_t raw = status_int(data, "percent_x10", 0);
    if (raw < 0)
        return 0;
    return raw > 1000 ? 1000 : (int)raw;
}

/* The headline, honest by construction: "complete (100.0% verified)"
 * only when the fail-closed predicate agrees, "walk complete (scripts
 * incomplete)" when the height got there but the scripts did not, and
 * the live phase with its percentage otherwise. */
static void validation_headline(struct status_card *card,
                                const struct zcl_cli_render_env *env,
                                const char *state, bool incomplete,
                                int percent)
{
    char line[96];
    if (strcmp(state, "disabled") == 0)
        (void)snprintf(line, sizeof(line),
                       "History validation: disabled (-nobgvalidation)");
    else if (strcmp(state, "complete") == 0 && !incomplete)
        (void)snprintf(line, sizeof(line),
                       "History validation: complete (100.0%% verified)");
    else if (strcmp(state, "complete") == 0)
        (void)snprintf(line, sizeof(line),
                       "History validation: walk complete (scripts "
                       "incomplete)");
    else {
        char phrase[40];
        validation_state_phrase(phrase, sizeof(phrase), state);
        (void)snprintf(line, sizeof(line),
                       "History validation: %s (%d.%d%%)", phrase,
                       percent / 10, percent % 10);
    }
    status_put_ascii_fit(card, line, env->ansi);
}

/* The height row, omitted only for a disabled walk that never moved. */
static void validation_height_row(struct status_card *card,
                                  int64_t verified, int64_t chain,
                                  bool disabled, int percent)
{
    if (disabled && verified == 0 && chain == 0)
        return;
    char row[64];
    (void)snprintf(row, sizeof(row), "  height    %lld / %lld (%d.%d%%)",
                   (long long)verified, (long long)chain, percent / 10,
                   percent % 10);
    status_put_ascii_fit(card, row, false);
}

/* What the walk has actually checked so far, with its speed when it
 * is moving. */
static void validation_checked_row(struct status_card *card,
                                   const struct json_value *data)
{
    int64_t sigs = status_int(data, "sigs_verified", 0);
    int64_t proofs = status_int(data, "proofs_verified", 0);
    int64_t bps = status_int(data, "blocks_per_sec", 0);
    char row[128];
    int w = snprintf(row, sizeof(row),
                     "  checked   %lld signatures, %lld shielded proofs",
                     (long long)sigs, (long long)proofs);
    if (bps > 0 && w > 0 && (size_t)w < sizeof(row))
        (void)snprintf(row + w, sizeof(row) - (size_t)w, " (%lld blk/s)",
                       (long long)bps);
    status_put_ascii_fit(card, row, false);
}

/* Appends one warning fact, "; "-separated, clamped to the buffer so
 * the join can never run off the end. */
static size_t validation_join(char *detail, size_t used, size_t cap,
                              const char *fact)
{
    if (used + 1 >= cap || !fact || !*fact)
        return used;
    const char *sep = used > 0 ? "; " : "";
    int w = snprintf(detail + used, cap - used, "%s%s", sep, fact);
    if (w <= 0)
        return used;
    return used + (size_t)w < cap ? used + (size_t)w : cap - 1;
}

/* The warning detail: exactly the non-zero facts this schema carries,
 * never a rounder story. When the service flags the walk incomplete
 * without exposing a count, that is the fact printed. */
static void validation_warning_detail(char *detail, size_t cap,
                                      int64_t skipped, int64_t undo_missing,
                                      bool below_chain)
{
    char fact[64];
    size_t used = 0;
    detail[0] = '\0';
    if (skipped > 0) {
        (void)snprintf(fact, sizeof(fact),
                       "%lld tx scripts skipped (missing undo)",
                       (long long)skipped);
        used = validation_join(detail, used, cap, fact);
    }
    if (undo_missing > 0) {
        (void)snprintf(fact, sizeof(fact), "%lld blocks missing undo",
                       (long long)undo_missing);
        used = validation_join(detail, used, cap, fact);
    }
    if (below_chain)
        used = validation_join(detail, used, cap, "walk below chain height");
    if (used == 0)
        (void)validation_join(detail, used, cap,
                              "validation service reports it incomplete");
}

/* The fail-closed warning row and its wrapped detail. */
static void validation_warning_row(struct status_card *card,
                                   int64_t skipped, int64_t undo_missing,
                                   bool below_chain)
{
    char detail[240], text[260];
    validation_warning_detail(detail, sizeof(detail), skipped, undo_missing,
                              below_chain);
    (void)snprintf(text, sizeof(text), "    %s", detail);
    status_put_ascii_fit(card, "  warning   verification incomplete", false);
    status_put_ascii_fit(card, text, false);
}

/* The whole card. The incomplete predicate is fail-closed: any
 * restored skip count, any undo-missing block this process saw, or a
 * walk below chain height keeps the card from claiming completion,
 * even when the document's own flag forgot to say so. */
static void validation_card(struct status_card *card,
                            const struct zcl_cli_render_env *env,
                            const struct json_value *data)
{
    const char *state = status_text(data, "state", "unknown");
    int64_t skipped = status_int(data, "script_verif_skipped_no_undo", 0);
    int64_t undo_missing = status_int(data, "undo_missing_blocks", 0);
    int64_t verified = status_int(data, "verified_height", 0);
    int64_t chain = status_int(data, "chain_height", 0);
    bool disabled = strcmp(state, "disabled") == 0;
    bool incomplete = json_get_bool(json_get(data, "verification_incomplete")) ||
                      skipped > 0 || undo_missing > 0 ||
                      (chain > 0 && verified < chain);
    int percent = validation_percent(data);
    validation_headline(card, env, state, incomplete, percent);
    validation_height_row(card, verified, chain, disabled, percent);
    validation_checked_row(card, data);
    if (incomplete && !disabled)
        validation_warning_row(card, skipped, undo_missing,
                               chain > 0 && verified < chain);
    status_next(card, disabled || (strcmp(state, "complete") == 0 &&
                                   !incomplete)
                       ? "z23 status" : "z23 ops state bg_validation");
}

size_t zcl_cli_render_validation_status(const struct json_value *root,
                                        const struct zcl_cli_render_env *env,
                                        char *out, size_t cap)
{
    return status_schema_card(root, env, out, cap,
                              "zcl.validation_status.v1", validation_card);
}

/* ── zcl.chain_tip.v1 human card ──────────────────────────────────── */

/* age_seconds in the microseconds blockers_age formats, clamped so the
 * scaling cannot overflow a signed int64. */
static int64_t tip_age_us(int64_t seconds)
{
    if (seconds > INT64_MAX / 1000000)
        return INT64_MAX;
    return seconds * 1000000;
}

/* The " (1m ago)" headline tail, empty when the tip's age is unknown
 * (the field is absent, null, or negative behind a skewed clock). */
static void tip_age_tail(char *out, size_t cap, int64_t age_seconds)
{
    out[0] = '\0';
    if (age_seconds < 0)
        return;
    char age[24];
    blockers_age(age, sizeof(age), tip_age_us(age_seconds));
    (void)snprintf(out, cap, " (%s ago)", age);
}

/* Line 1: the tip height, with the age tail when the age is known. */
static void tip_headline(struct status_card *card,
                         const struct zcl_cli_render_env *env,
                         int64_t height, const char *tail)
{
    char line[96];
    (void)snprintf(line, sizeof(line), "Chain tip: block %lld%s",
                   (long long)height, tail);
    status_put_ascii_fit(card, line, env->ansi);
}

/* The tip hash row: the full 64-hex block identity, wrapped to the card
 * width by the row fitter instead of truncated. */
static void tip_hash_row(struct status_card *card, const char *hash)
{
    char row[96];
    (void)snprintf(row, sizeof(row), "  hash      %s", hash);
    status_put_ascii_fit(card, row, false);
}

/* The difficulty row, printed as carried (real or whole number) and
 * omitted when the document has none worth showing. */
static void tip_difficulty_row(struct status_card *card,
                               const struct json_value *v)
{
    char row[64];
    if (v && v->type == JSON_REAL && v->val.d > 0.0)
        (void)snprintf(row, sizeof(row), "  difficulty %.2f", v->val.d);
    else if (v && v->type == JSON_INT && v->val.i > 0)
        (void)snprintf(row, sizeof(row), "  difficulty %lld",
                       (long long)v->val.i);
    else
        return;
    status_put_ascii_fit(card, row, false);
}

/* The whole card: one bold headline with the tip's human age, the
 * wrapped full hash, the difficulty when present, then the one next
 * command. The raw facts a node operator wants (unix time, decimal
 * bits, chain-work hex, _page telemetry) are machine copy and never
 * reach the human card. */
static void chain_tip_card(struct status_card *card,
                           const struct zcl_cli_render_env *env,
                           const struct json_value *data)
{
    const struct json_value *age = json_get(data, "age_seconds");
    int64_t age_seconds = age && age->type == JSON_INT ? age->val.i : -1;
    char tail[32];
    tip_age_tail(tail, sizeof(tail), age_seconds);
    tip_headline(card, env, status_int(data, "height", 0), tail);
    tip_hash_row(card, status_text(data, "hash", "?"));
    tip_difficulty_row(card, json_get(data, "difficulty"));
    status_next(card, "z23 status");
}

size_t zcl_cli_render_chain_tip(const struct json_value *root,
                                const struct zcl_cli_render_env *env,
                                char *out, size_t cap)
{
    return status_schema_card(root, env, out, cap, "zcl.chain_tip.v1",
                              chain_tip_card);
}

/* The shape-keyed success-card chain behind render_card() in
 * cli_render.c: supply, chain tip, sync status, validation status,
 * blockers, wallet balance, wallet status, network status, onion
 * status, mempool status -- first matching schema wins, 0 when none
 * does. */
size_t zcl_cli_render_core_card(const struct json_value *root,
                                const struct zcl_cli_render_env *env,
                                char *out, size_t cap)
{
    size_t n = zcl_cli_render_supply(root, env, out, cap);
    if (n == 0)
        n = zcl_cli_render_chain_tip(root, env, out, cap);
    if (n == 0)
        n = zcl_cli_render_sync_status(root, env, out, cap);
    if (n == 0)
        n = zcl_cli_render_validation_status(root, env, out, cap);
    if (n == 0)
        n = zcl_cli_render_blockers(root, env, out, cap);
    if (n == 0)
        n = zcl_cli_render_wallet_balance(root, env, out, cap);
    if (n == 0)
        n = zcl_cli_render_wallet_status(root, env, out, cap);
    if (n == 0)
        n = zcl_cli_render_network_status(root, env, out, cap);
    if (n == 0)
        n = zcl_cli_render_onion_status(root, env, out, cap);
    if (n == 0)
        n = zcl_cli_render_mempool_status(root, env, out, cap);
    return n;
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
    if (!no_node_headline)
        status_web(&card, data);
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
