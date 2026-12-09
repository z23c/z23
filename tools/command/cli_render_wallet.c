/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * purpose: Human terminal cards for `z23 core wallet balance` and
 * `z23 core wallet status` (zcl.wallet_balance.v1, zcl.wallet_status.v1).
 * Canonical JSON stays byte-identical: only a matching ok:true envelope
 * renders, and machines or short buffers return 0 so the caller prints
 * the canonical JSON. Untrusted strings are sanitized to 0x20..0x7e,
 * telemetry never reaches a human, and persistence damage outranks a
 * "ready" claim. This file allocates nothing.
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
