/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * purpose: Human terminal cards for `z23 core wallet balance`,
 * `z23 core wallet status`, `z23 core wallet summary` and
 * `z23 core wallet audit` (zcl.wallet_balance.v1, zcl.wallet_status.v1,
 * zcl.wallet_summary.v1, zcl.wallet_audit.v1), plus the wallet-card
 * dispatcher zcl_cli_render_wallet_card() behind zcl_cli_render_core_card.
 * Canonical JSON stays byte-identical: only a matching ok:true envelope
 * renders, and machines or short buffers return 0 so the caller prints
 * the canonical JSON. Untrusted strings are sanitized to 0x20..0x7e,
 * telemetry never reaches a human, and persistence damage outranks a
 * "ready" claim; the audit card never calls a wallet clean while
 * summary facts are missing or disagree. This file allocates nothing.
 */

#include "command/cli_render_priv.h"

#include "command/cli_render.h"
#include "json/json.h"

#include <stdarg.h>
#include <stdio.h>
#include <string.h>

struct wcard {
    char *out;
    size_t cap, len, width;
    bool ok, ansi;
};

/* Append n bytes; the whole card fails closed when they do not fit. */
static void wcard_put(struct wcard *c, const char *s, size_t n)
{
    if (c->ok && n < c->cap - c->len) {
        memcpy(c->out + c->len, s, n);
        c->len += n;
        c->out[c->len] = '\0';
    } else {
        c->ok = false;
    }
}

/* Printable-ASCII copy of src in dst: outside 0x20..0x7e becomes '?'. */
static void wcard_san(char *dst, size_t cap, const char *src)
{
    size_t n = 0;
    if (!dst || cap == 0)
        return;
    while (src && src[n] != '\0' && n + 1 < cap) {
        unsigned char ch = (unsigned char)src[n];
        dst[n] = (ch >= 0x20 && ch <= 0x7e) ? (char)ch : '?';
        n++;
    }
    dst[n] = '\0';
}

/* Bold on/off wrapper token, nothing when ANSI is off. */
static void wcard_emph(struct wcard *c, bool bold, bool on)
{
    if (bold)
        wcard_put(c, on ? "\033[1m" : "\033[0m", 4);
}

/* text wrapped to the card width: each line is bold when asked and
 * continuation lines start at column `indent`; breaks at spaces, and
 * a word with no room is broken hard so the card always progresses. */
static void wcard_wrap(struct wcard *c, size_t indent, bool bold,
                       const char *text)
{
    size_t room = c->width > indent ? c->width - indent : 1u;
    while (c->ok) {
        size_t n = 0;
        while (text[n] != '\0' && n < room)
            n++;
        size_t cut = n;
        while (text[n] != '\0' && cut > 0 && text[cut - 1] != ' ')
            cut--;
        if (cut > 0 && text[n] != '\0')
            cut--;
        if (cut == 0)
            cut = n;
        wcard_emph(c, bold, true);
        wcard_put(c, text, cut);
        wcard_emph(c, bold, false);
        wcard_put(c, "\n", 1);
        if (text[n] == '\0')
            return;
        text += cut;
        if (*text == ' ')
            text++;
        for (n = 0; n < indent; n++)
            wcard_put(c, " ", 1);
    }
}

/* One row: "  <label padded to 11> <value>", value column at 14. */
static void wcard_row(struct wcard *c, const char *label, const char *text)
{
    char head[16];
    snprintf(head, sizeof(head), "  %-11s ", label);
    wcard_put(c, head, strlen(head));
    wcard_wrap(c, 14, false, text);
}

/* One row from a printf-style value. */
static void wcard_rowf(struct wcard *c, const char *label,
                       const char *fmt, ...)
{
    char text[128];
    va_list ap;
    va_start(ap, fmt);
    (void)vsnprintf(text, sizeof(text), fmt, ap);
    va_end(ap);
    wcard_row(c, label, text);
}

/* true when a decimal amount string carries a non-zero digit. */
static bool wcard_nonzero(const char *s)
{
    for (size_t i = 0; s[i] != '\0'; i++)
        if (s[i] >= '1' && s[i] <= '9')
            return true;
    return false;
}

/* " (+<amount> tail)" when non-zero, empty when zero, plain when signed. */
static void wcard_tail(char *out, size_t cap, const char *amount,
                       const char *tail)
{
    if (!wcard_nonzero(amount)) {
        out[0] = '\0';
        return;
    }
    if (amount[0] == '-')
        snprintf(out, cap, " (%s %s)", amount, tail);
    else
        snprintf(out, cap, " (+%s %s)", amount, tail);
}

/* One fact appended to a ", "-joined detail list, never past cap. */
static size_t wcard_join(char *dst, size_t cap, size_t used,
                         const char *fact)
{
    if (!fact || fact[0] == '\0' || used + 1 >= cap)
        return used;
    if (used > 0 && used + 2 < cap) {
        dst[used++] = ',';
        dst[used++] = ' ';
    }
    for (size_t i = 0; fact[i] != '\0' && used + 1 < cap; i++)
        dst[used++] = fact[i];
    dst[used] = '\0';
    return used;
}

/* The data object of an ok:true envelope carrying `schema`, or NULL. */
static const struct json_value *wcard_doc(const struct json_value *root,
                                          const struct zcl_cli_render_env *env,
                                          const char *out, size_t cap,
                                          const char *schema)
{
    const struct json_value *ok = json_get(root, "ok");
    const struct json_value *data;
    if (!root || root->type != JSON_OBJ || !env || !env->human || !out ||
        cap == 0)
        return NULL;
    if (!ok || ok->type != JSON_BOOL || !json_get_bool(ok))
        return NULL;
    if (strcmp(json_get_str(json_get(root, "data_schema")), schema) != 0)
        return NULL;
    data = json_get(root, "data");
    if (!data || data->type != JSON_OBJ)
        return NULL;
    return data;
}

/* Shared entry tail: validate, start, build, fail closed on overflow. */
static size_t wcard_render(const struct json_value *root,
                           const struct zcl_cli_render_env *env,
                           char *out, size_t cap, const char *schema,
                           void (*build)(struct wcard *,
                                         const struct json_value *))
{
    const struct json_value *d = wcard_doc(root, env, out, cap, schema);
    struct wcard c;
    if (!d)
        return 0;
    c.out = out;
    c.cap = cap;
    c.len = 0;
    c.ok = true;
    c.ansi = env->ansi;
    c.width = env->width >= 40 && env->width <= 240
                   ? (size_t)env->width : 80u;
    out[0] = '\0';
    build(&c, d);
    if (!c.ok) {
        out[0] = '\0';
        return 0;
    }
    return c.len;
}

/* Fail-closed persistence verdict: damage or a missing report both count. */
static bool wcard_persist_attention(const struct json_value *p)
{
    if (!p || p->type != JSON_OBJ)
        return true;
    return !json_get_bool(json_get(p, "healthy")) ||
           json_get_int(json_get(p, "corrupt_rows")) > 0 ||
           json_get_bool(json_get(p, "mismatch")) ||
           json_get_int(json_get(p, "sapling_damaged")) > 0;
}

/* "encrypted, locked" / "encrypted, unlocked" / "unencrypted". */
static void wcard_lock_summary(char *out, size_t cap,
                               const struct json_value *lock)
{
    if (!json_get_bool(json_get(lock, "encrypted_at_rest")))
        snprintf(out, cap, "unencrypted");
    else if (json_get_bool(json_get(lock, "locked")))
        snprintf(out, cap, "encrypted, locked");
    else
        snprintf(out, cap, "encrypted, unlocked");
}

/* The zcl.wallet_balance.v1 card: total headline, three amount rows
 * (encumbered only while it carries value), the sync line, the
 * disagreement warning, then the next command. */
static void wcard_balance(struct wcard *c, const struct json_value *d)
{
    char total[24], amount[24], head[72];
    int64_t wallet_h = json_get_int(json_get(d, "wallet_height"));
    int64_t chain_h = json_get_int(json_get(d, "chain_height"));
    int64_t durable =
        json_get_int(json_get(d, "durable_confirmed_transactions"));
    const struct json_value *agree = json_get(d, "transparent_sources_agree");
    wcard_san(total, sizeof(total), json_get_str(json_get(d, "total")));
    if (total[0] != '\0')
        snprintf(head, sizeof(head), "Wallet balance: %s ZCL", total);
    else
        snprintf(head, sizeof(head), "Wallet balance: unavailable");
    wcard_wrap(c, 0, c->ansi, head);
    wcard_san(amount, sizeof(amount), json_get_str(json_get(d, "transparent")));
    wcard_rowf(c, "transparent", "%s ZCL", amount[0] ? amount : "-");
    wcard_san(amount, sizeof(amount), json_get_str(json_get(d, "private")));
    wcard_rowf(c, "private", "%s ZCL", amount[0] ? amount : "-");
    wcard_san(amount, sizeof(amount), json_get_str(json_get(d, "encumbered")));
    if (wcard_nonzero(amount))
        wcard_rowf(c, "encumbered", "%s ZCL", amount);
    if (wallet_h >= chain_h)
        wcard_rowf(c, "synced", "block %lld (%lld confirmed tx)",
                   (long long)wallet_h, (long long)durable);
    else
        wcard_rowf(c, "synced", "block %lld of %lld (catching up)",
                   (long long)wallet_h, (long long)chain_h);
    if (agree && agree->type == JSON_BOOL && !agree->val.b)
        wcard_row(c, "warning",
                  "memory and durable transparent balances differ");
    wcard_put(c, "next: ", 6);
    wcard_wrap(c, 6, false, "z23 core wallet status");
}

/* The balance row: unavailable, or the amount with its tails. */
static void wcard_balance_row(struct wcard *c, const struct json_value *d)
{
    char balance[24], unconf[24], immature[24], t1[40], t2[40];
    wcard_san(balance, sizeof(balance), json_get_str(json_get(d, "balance")));
    wcard_san(unconf, sizeof(unconf),
              json_get_str(json_get(d, "unconfirmed_balance")));
    wcard_san(immature, sizeof(immature),
              json_get_str(json_get(d, "immature_balance")));
    if (!json_get_bool(json_get(d, "balance_available")) ||
        balance[0] == '\0') {
        wcard_row(c, "balance", "unavailable");
        return;
    }
    wcard_tail(t1, sizeof(t1), unconf, "unconfirmed");
    wcard_tail(t2, sizeof(t2), immature, "immature");
    wcard_rowf(c, "balance", "%s ZCL%s%s", balance, t1, t2);
}

/* The shielded row: calm only when the prover and every witness are
 * ready; otherwise exactly the facts that are not. */
static void wcard_shielded_row(struct wcard *c, const struct json_value *s)
{
    char facts[96], count[48];
    size_t used = 0;
    bool prover = json_get_bool(json_get(s, "prover_ready"));
    bool witness = json_get_bool(json_get(s, "witness_ready"));
    int64_t missing = json_get_int(json_get(s, "witness_missing_notes"));
    int64_t stale = json_get_int(json_get(s, "witness_stale_notes"));
    if (prover && witness && missing <= 0 && stale <= 0) {
        wcard_row(c, "shielded", "prover ready, witnesses ready");
        return;
    }
    used = wcard_join(facts, sizeof(facts), 0,
                      prover ? NULL : "prover not ready");
    used = wcard_join(facts, sizeof(facts), used,
                      witness ? NULL : "witnesses not ready");
    if (missing > 0) {
        snprintf(count, sizeof(count), "%lld notes missing witnesses",
                 (long long)missing);
        used = wcard_join(facts, sizeof(facts), used, count);
    }
    if (stale > 0) {
        snprintf(count, sizeof(count), "%lld notes with stale witnesses",
                 (long long)stale);
        used = wcard_join(facts, sizeof(facts), used, count);
    }
    if (used == 0)
        used = wcard_join(facts, sizeof(facts), 0,
                          "witnesses need attention");
    wcard_row(c, "shielded", facts);
}

/* The storage row: healthy counts, or the exact damage named. */
static void wcard_storage_row(struct wcard *c, const struct json_value *d,
                              const struct json_value *p)
{
    char detail[112], count[48], last_error[64];
    size_t used = 0;
    int64_t corrupt = json_get_int(json_get(p, "corrupt_rows"));
    int64_t damaged = json_get_int(json_get(p, "sapling_damaged"));
    if (!wcard_persist_attention(p)) {
        wcard_rowf(c, "storage", "healthy (%lld tx, %lld keys in pool)",
                   (long long)json_get_int(json_get(d, "txcount")),
                   (long long)json_get_int(json_get(d, "keypoolsize")));
        return;
    }
    if (corrupt > 0) {
        snprintf(count, sizeof(count), "%lld corrupt rows",
                 (long long)corrupt);
        used = wcard_join(detail, sizeof(detail), used, count);
    }
    if (json_get_bool(json_get(p, "mismatch")))
        used = wcard_join(detail, sizeof(detail), used, "row mismatch");
    if (damaged > 0) {
        snprintf(count, sizeof(count), "%lld damaged shielded rows",
                 (long long)damaged);
        used = wcard_join(detail, sizeof(detail), used, count);
    }
    wcard_san(last_error, sizeof(last_error),
              json_get_str(json_get(p, "last_error")));
    if (last_error[0] != '\0')
        used = wcard_join(detail, sizeof(detail), used, last_error);
    if (used == 0)
        used = wcard_join(detail, sizeof(detail), 0, "needs attention");
    wcard_rowf(c, "storage", "unhealthy (%s)", detail);
}

/* The zcl.wallet_status.v1 card: honest headline, balance, shielded
 * witnesses, storage health, scan and fee rows when carried, then
 * the one next command. */
static void wcard_status(struct wcard *c, const struct json_value *d)
{
    const struct json_value *p = json_get(d, "persistence");
    const struct json_value *scan = json_get(d, "scan");
    char readiness[24], locksum[24], status[24], fee[24], head[72];
    if (wcard_persist_attention(p)) {
        snprintf(head, sizeof(head), "Wallet: attention needed");
    } else {
        wcard_san(readiness, sizeof(readiness),
                  json_get_str(json_get(d, "wallet_readiness")));
        if (readiness[0] == '\0')
            snprintf(readiness, sizeof(readiness), "unknown");
        wcard_lock_summary(locksum, sizeof(locksum), json_get(d, "lock"));
        snprintf(head, sizeof(head), "Wallet: %s (%s)", readiness, locksum);
    }
    wcard_wrap(c, 0, c->ansi, head);
    wcard_balance_row(c, d);
    wcard_shielded_row(c, json_get(d, "sapling"));
    wcard_storage_row(c, d, p);
    if (scan && scan->type == JSON_OBJ) {
        wcard_san(status, sizeof(status),
                  json_get_str(json_get(scan, "status")));
        if (status[0] == '\0')
            snprintf(status, sizeof(status), "unknown");
        wcard_rowf(c, "scan", "%s (block %lld)", status,
                   (long long)json_get_int(json_get(scan, "scanned_through")));
    }
    wcard_san(fee, sizeof(fee), json_get_str(json_get(d, "paytxfee")));
    if (fee[0] != '\0')
        wcard_rowf(c, "fee", "%s ZCL/kB", fee);
    wcard_put(c, "next: ", 6);
    wcard_wrap(c, 6, false, "z23 core wallet balance");
}

/* "encrypted, locked" / "encrypted, unlocked" / "unencrypted" from the
 * flat `locked` / `encrypted` booleans the summary schema carries
 * (no nested lock object). */
static void wcard_lock_top(char *out, size_t cap,
                            const struct json_value *d)
{
    if (!json_get_bool(json_get(d, "encrypted")))
        snprintf(out, cap, "unencrypted");
    else if (json_get_bool(json_get(d, "locked")))
        snprintf(out, cap, "encrypted, locked");
    else
        snprintf(out, cap, "encrypted, unlocked");
}

/* ", <amount> <label>" when the amount carries value, else "". */
static void wcard_csv_tail(char *out, size_t cap, const struct json_value *d,
                           const char *key, const char *label)
{
    char amount[24];
    wcard_san(amount, sizeof(amount), json_get_str(json_get(d, key)));
    if (!wcard_nonzero(amount)) {
        out[0] = '\0';
        return;
    }
    (void)snprintf(out, cap, ", %s %s", amount, label);
}

/* The zcl.wallet_summary.v1 headline: balance unavailable outranks
 * everything, a send block outranks the lock state, and only a wallet
 * that can actually be described gets its readiness and lock summary. */
static void wcard_summary_head(struct wcard *c, const struct json_value *d,
                               bool blocked)
{
    char readiness[24], locksum[24], head[72];
    wcard_san(readiness, sizeof(readiness),
              json_get_str(json_get(d, "wallet_readiness")));
    if (readiness[0] == '\0')
        snprintf(readiness, sizeof(readiness), "unknown");
    if (!json_get_bool(json_get(d, "balance_available")))
        snprintf(head, sizeof(head), "Wallet summary: balance unavailable");
    else if (blocked)
        snprintf(head, sizeof(head), "Wallet summary: %s (send blocked)",
                 readiness);
    else {
        wcard_lock_top(locksum, sizeof(locksum), d);
        snprintf(head, sizeof(head), "Wallet summary: %s (%s)", readiness,
                 locksum);
    }
    wcard_wrap(c, 0, c->ansi, head);
}

/* The private row: spendable shielded funds with the pending, unready
 * and sending tails, each only while it carries value. A missing or
 * null amount (shielded keys unavailable) reads as "-". */
static void wcard_summary_private_row(struct wcard *c,
                                      const struct json_value *d)
{
    char spendable[24], t1[40], t2[40], t3[40], text[192];
    wcard_san(spendable, sizeof(spendable),
              json_get_str(json_get(d, "spendable")));
    wcard_csv_tail(t1, sizeof(t1), d, "pending", "pending");
    wcard_csv_tail(t2, sizeof(t2), d, "unready", "unready");
    wcard_csv_tail(t3, sizeof(t3), d, "sending", "sending");
    (void)snprintf(text, sizeof(text), "%s ZCL spendable%s%s%s",
                   spendable[0] ? spendable : "-", t1, t2, t3);
    wcard_row(c, "private", text);
}

/* The public row: mature transparent funds, plus the immature tail only
 * while it carries value. */
static void wcard_summary_public_row(struct wcard *c,
                                     const struct json_value *d)
{
    char funds[24], t1[40];
    wcard_san(funds, sizeof(funds), json_get_str(json_get(d, "public")));
    wcard_csv_tail(t1, sizeof(t1), d, "immature", "immature");
    wcard_rowf(c, "public", "%s ZCL%s", funds[0] ? funds : "-", t1);
}

/* The shielded row: the state name with the reconciling-note count and
 * the loaded key count, each only while it is non-zero. */
static void wcard_summary_shielded_row(struct wcard *c,
                                       const struct json_value *d)
{
    char state[24], text[96];
    size_t used;
    int64_t reconciling = json_get_int(json_get(d, "reconciling_notes"));
    int64_t keys = json_get_int(json_get(d, "shielded_keys"));
    wcard_san(state, sizeof(state),
              json_get_str(json_get(d, "shielded_state")));
    if (state[0] == '\0')
        snprintf(state, sizeof(state), "unknown");
    (void)snprintf(text, sizeof(text), "%s", state);
    used = strlen(text);
    if (reconciling > 0 && used + 1 < sizeof(text))
        (void)snprintf(text + used, sizeof(text) - used,
                       " (%lld reconciling)", (long long)reconciling);
    used = strlen(text);
    if (keys > 0 && used + 1 < sizeof(text))
        (void)snprintf(text + used, sizeof(text) - used, " (%lld key(s))",
                       (long long)keys);
    wcard_row(c, "shielded", text);
}

/* The sync row: the scan position, current only when the document's
 * own current flag says the wallet caught up, the block distance
 * otherwise. */
static void wcard_summary_sync_row(struct wcard *c,
                                   const struct json_value *d)
{
    int64_t scanned = json_get_int(json_get(d, "scanned_through_height"));
    int64_t behind = json_get_int(json_get(d, "blocks_behind"));
    if (json_get_bool(json_get(d, "current")))
        wcard_rowf(c, "sync", "block %lld (current)", (long long)scanned);
    else
        wcard_rowf(c, "sync", "block %lld (%lld blocks behind)",
                   (long long)scanned, (long long)behind);
}

/* The zcl.wallet_summary.v1 card: honest headline, the private/public/
 * shielded/sync rows, the send-block reason while the wallet_spend
 * guard refuses, then the one next command. Raw *_zat integers and the
 * _page descriptor never appear. */
static void wcard_summary(struct wcard *c, const struct json_value *d)
{
    char reason[64];
    bool blocked;
    wcard_san(reason, sizeof(reason),
              json_get_str(json_get(d, "send_blocked_reason")));
    blocked = !json_get_bool(json_get(d, "send_allowed")) &&
              reason[0] != '\0';
    wcard_summary_head(c, d, blocked);
    wcard_summary_private_row(c, d);
    wcard_summary_public_row(c, d);
    wcard_summary_shielded_row(c, d);
    wcard_summary_sync_row(c, d);
    if (blocked)
        wcard_row(c, "blocked", reason);
    wcard_put(c, "next: ", 6);
    wcard_wrap(c, 6, false, "z23 core wallet balance");
}

/* The zcl.wallet_audit.v1 facts this card prints, fail-closed: a
 * missing or non-object summary is never clean, and zero-looking
 * amounts must be exactly zero to count as agreeing. */
struct waudit {
    char verified_balance[24], phantom_balance[24], shielded_balance[24];
    char true_total[24], discrepancy[24];
    int64_t chain_height, phantom_utxos, verified_utxos, shielded_notes;
    bool have_summary, clean, warn;
};

static void waudit_facts(struct waudit *f, const struct json_value *d)
{
    const struct json_value *s = json_get(d, "summary");
    f->have_summary = s && s->type == JSON_OBJ;
    wcard_san(f->verified_balance, sizeof(f->verified_balance),
              json_get_str(json_get(s, "verified_balance")));
    wcard_san(f->phantom_balance, sizeof(f->phantom_balance),
              json_get_str(json_get(s, "phantom_balance")));
    wcard_san(f->shielded_balance, sizeof(f->shielded_balance),
              json_get_str(json_get(s, "shielded_balance")));
    wcard_san(f->true_total, sizeof(f->true_total),
              json_get_str(json_get(s, "true_total_balance")));
    wcard_san(f->discrepancy, sizeof(f->discrepancy),
              json_get_str(json_get(s, "discrepancy")));
    f->chain_height = json_get_int(json_get(d, "chain_height"));
    f->phantom_utxos = json_get_int(json_get(s, "phantom_utxos"));
    f->verified_utxos = json_get_int(json_get(s, "verified_utxos"));
    f->shielded_notes = json_get_int(json_get(s, "shielded_notes"));
    f->clean = f->have_summary && f->phantom_utxos == 0 &&
               !wcard_nonzero(f->phantom_balance) &&
               !wcard_nonzero(f->discrepancy);
    f->warn = f->phantom_utxos > 0 || wcard_nonzero(f->phantom_balance) ||
              wcard_nonzero(f->discrepancy);
}

/* The audit headline: clean only under the fail-closed predicate,
 * "discrepancy detected" for every other shape of evidence. */
static void wcard_audit_head(struct wcard *c, const struct waudit *f)
{
    char head[72];
    if (f->clean)
        (void)snprintf(head, sizeof(head),
                       "Wallet audit: clean (block %lld)",
                       (long long)f->chain_height);
    else
        (void)snprintf(head, sizeof(head),
                       "Wallet audit: discrepancy detected (block %lld)",
                       (long long)f->chain_height);
    wcard_wrap(c, 0, c->ansi, head);
}

/* The total row: the true total with its public and shielded parts;
 * missing amounts read as "-". */
static void wcard_audit_total_row(struct wcard *c, const struct waudit *f)
{
    wcard_rowf(c, "total", "%s ZCL (%s public, %s shielded)",
               f->true_total[0] ? f->true_total : "-",
               f->verified_balance[0] ? f->verified_balance : "-",
               f->shielded_balance[0] ? f->shielded_balance : "-");
}

/* The counting row: verified transparent UTXOs and shielded notes. */
static void wcard_audit_utxos_row(struct wcard *c, const struct waudit *f)
{
    wcard_rowf(c, "utxos", "%lld verified, %lld shielded note(s)",
               (long long)f->verified_utxos, (long long)f->shielded_notes);
}

/* The warning row, only when the phantom facts disagree: exactly the
 * phantom UTXO count, the phantom amount and the discrepancy. */
static void wcard_audit_warning_row(struct wcard *c, const struct waudit *f)
{
    wcard_rowf(c, "warning", "%lld phantom UTXO(s) (%s ZCL), discrepancy "
                             "%s ZCL",
               (long long)f->phantom_utxos, f->phantom_balance,
               f->discrepancy);
}

/* One address row: the address, its chain-verified balance and count. */
static void wcard_audit_address_row(struct wcard *c,
                                    const struct json_value *a)
{
    char addr[128], balance[24], text[192];
    wcard_san(addr, sizeof(addr), json_get_str(json_get(a, "address")));
    wcard_san(balance, sizeof(balance),
              json_get_str(json_get(a, "verified_balance")));
    if (addr[0] == '\0')
        snprintf(addr, sizeof(addr), "-");
    (void)snprintf(text, sizeof(text), "%s  %s ZCL (%lld UTXO(s))", addr,
                   balance[0] ? balance : "-",
                   (long long)json_get_int(json_get(a, "verified_utxos")));
    wcard_row(c, "address", text);
}

/* Up to four address rows, then the "... more" pointer so a large
 * wallet stays bounded and the JSON stays the full truth. */
static void wcard_audit_addresses(struct wcard *c,
                                  const struct json_value *d)
{
    const struct json_value *items = json_get(d, "addresses");
    size_t total = items && items->type == JSON_ARR
        ? items->num_children : 0;
    size_t shown = total > 4 ? 4 : total;
    for (size_t i = 0; i < shown; i++)
        wcard_audit_address_row(c, json_at(items, i));
    if (total > 4)
        wcard_rowf(c, "...", "(%zu more addresses, use --json)",
                   total - 4);
}

/* The zcl.wallet_audit.v1 card: the fail-closed verdict headline, the
 * total and counting rows, the phantom warning only when the facts
 * disagree, up to four address rows, then the one next command. The
 * per-UTXO lists and the _page descriptor never appear. */
static void wcard_audit(struct wcard *c, const struct json_value *d)
{
    struct waudit f;
    waudit_facts(&f, d);
    wcard_audit_head(c, &f);
    wcard_audit_total_row(c, &f);
    wcard_audit_utxos_row(c, &f);
    if (f.warn)
        wcard_audit_warning_row(c, &f);
    wcard_audit_addresses(c, d);
    wcard_put(c, "next: ", 6);
    wcard_wrap(c, 6, false, "z23 core wallet status");
}

size_t zcl_cli_render_wallet_balance(const struct json_value *root,
                                     const struct zcl_cli_render_env *env,
                                     char *out, size_t cap)
{
    return wcard_render(root, env, out, cap, "zcl.wallet_balance.v1",
                        wcard_balance);
}

size_t zcl_cli_render_wallet_status(const struct json_value *root,
                                    const struct zcl_cli_render_env *env,
                                    char *out, size_t cap)
{
    return wcard_render(root, env, out, cap, "zcl.wallet_status.v1",
                        wcard_status);
}

size_t zcl_cli_render_wallet_summary(const struct json_value *root,
                                     const struct zcl_cli_render_env *env,
                                     char *out, size_t cap)
{
    return wcard_render(root, env, out, cap, "zcl.wallet_summary.v1",
                        wcard_summary);
}

size_t zcl_cli_render_wallet_audit(const struct json_value *root,
                                   const struct zcl_cli_render_env *env,
                                   char *out, size_t cap)
{
    return wcard_render(root, env, out, cap, "zcl.wallet_audit.v1",
                        wcard_audit);
}

/* The wallet-card chain one core dispatch needs: balance, status,
 * summary, audit -- first matching schema wins, 0 when none does. */
size_t zcl_cli_render_wallet_card(const struct json_value *root,
                                  const struct zcl_cli_render_env *env,
                                  char *out, size_t cap)
{
    size_t n = zcl_cli_render_wallet_balance(root, env, out, cap);
    if (n == 0)
        n = zcl_cli_render_wallet_status(root, env, out, cap);
    if (n == 0)
        n = zcl_cli_render_wallet_summary(root, env, out, cap);
    if (n == 0)
        n = zcl_cli_render_wallet_audit(root, env, out, cap);
    return n;
}
