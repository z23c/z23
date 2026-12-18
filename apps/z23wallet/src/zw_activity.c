/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: the Activity rows as beta13's TxTableModel holds and words them:
 * the Type word, the privacy pill (with the De-shield rule), "yyyy-MM-dd hh:mm"
 * dates, memo decoding (text, or hex when the bytes are not text), the
 * "Reply to" address test, newest-first stable ordering with a content
 * fingerprint, and a safely escaped CSV. Pure data: no node, no window. */
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "base/hex.h"
#include "base/safe_alloc.h"
#include "platform/private_file.h"
#include "zw.h"

#define MEMO_MAX 1100 /* a 512 byte memo as hex is 1024 characters */

/* ---- storage ---- */

void zw_activity_free(struct zw_activity *a)
{
    if (!a) return;
    free(a->rows);
    free(a->matches);
    free(a->pool);
    free(a);
}

const char *zw_act_memo(const struct zw_activity *a, const struct zw_tx *t)
{
    return a && t && t->memo_off && t->memo_off < a->pool_used ? a->pool + t->memo_off : "";
}

static void *reserve_items(void *items, size_t *capacity, size_t need, size_t initial,
                           size_t width, const char *label)
{
    if (need <= *capacity) return items;
    size_t cap = *capacity ? *capacity : initial;
    while (cap < need) {
        if (cap > SIZE_MAX / 2) return NULL;
        cap *= 2;
    }
    if (cap > SIZE_MAX / width) return NULL;
    void *larger = zcl_realloc(items, cap * width, label);
    if (larger) *capacity = cap;
    return larger;
}

uint32_t zw_activity_memo_add(struct zw_activity *a, const char *s)
{
    size_t len = strlen(s) + 1;
    size_t start = a->pool_used ? a->pool_used : 1;
    if (len > UINT32_MAX - start) return 0;
    char *pool = reserve_items(a->pool, &a->pool_cap, start + len, 4096, sizeof(*pool), "zw_act_pool");
    if (!pool) return 0;
    a->pool = pool;
    a->pool[0] = 0; /* offset zero means no memo */
    uint32_t off = (uint32_t)start;
    memcpy(a->pool + off, s, len);
    a->pool_used = start + len;
    return off;
}

bool zw_activity_push(struct zw_activity *a, const struct zw_tx *t, const char *memo)
{
    if (a->n >= ZW_ACT_MAX) { a->more = true; return true; }
    struct zw_tx *rows = reserve_items(a->rows, &a->cap, a->n + 1, 256, sizeof(*rows), "zw_act_rows");
    if (!rows) return false;
    a->rows = rows;
    struct zw_tx *d = &a->rows[a->n];
    *d = *t;
    d->memo_off = memo && memo[0] ? zw_activity_memo_add(a, memo) : 0;
    if (memo && memo[0] && !d->memo_off) return false;
    a->n++;
    return true;
}

static int tx_cmp(const void *pa, const void *pb)
{
    const struct zw_tx *a = pa, *b = pb;
    int64_t ta = a->time > 0 ? a->time : INT64_MAX, tb = b->time > 0 ? b->time : INT64_MAX; /* no time yet: just arrived */
    if (ta != tb) return ta > tb ? -1 : 1; /* newest first */
    int c = strcmp(a->txid, b->txid);
    if (c) return c;
    if (a->kind != b->kind) return a->kind < b->kind ? -1 : 1;
    if (a->zat != b->zat) return a->zat < b->zat ? -1 : 1;
    /* beta15 prepends received outputs while traversing shielded addresses in ascending order. */
    if (a->kind == ZW_TX_RECEIVED && a->addr[0] == 'z' && b->addr[0] == 'z')
        return strcmp(b->addr, a->addr);
    return strcmp(a->addr, b->addr);
}

static uint64_t fnv(uint64_t h, const void *p, size_t n)
{
    const unsigned char *c = p;
    for (size_t i = 0; i < n; i++) h = (h ^ c[i]) * UINT64_C(1099511628211);
    return h;
}

/* Every render-affecting field, confirmations included: a 0-conf row turning
 * confirmed changes the fingerprint and repaints; an identical refresh does not. */
void zw_activity_finish(struct zw_activity *a)
{
    if (a->n > 1) qsort(a->rows, a->n, sizeof(*a->rows), tx_cmp);
    uint64_t h = UINT64_C(1469598103934665603);
    h = fnv(h, &a->n, sizeof(a->n));
    h = fnv(h, &a->scanned, sizeof(a->scanned));
    h = fnv(h, &a->more, sizeof(a->more));
    h = fnv(h, &a->cut, sizeof(a->cut));
    h = fnv(h, &a->partial, sizeof(a->partial));
    h = fnv(h, &a->shielded_unavailable, sizeof(a->shielded_unavailable));
    for (size_t i = 0; i < a->n; i++) {
        const struct zw_tx *t = &a->rows[i];
        h = fnv(h, &t->time, sizeof(t->time));
        h = fnv(h, &t->zat, sizeof(t->zat));
        h = fnv(h, &t->confs, sizeof(t->confs));
        h = fnv(h, t->txid, strlen(t->txid));
        h = fnv(h, t->addr, strlen(t->addr));
        h = fnv(h, t->cat, strlen(t->cat));
        const char *m = zw_act_memo(a, t);
        h = fnv(h, m, strlen(m));
        unsigned char fl[6] = { t->kind, t->expired, t->memo_hex, t->from_shielded, t->public_hint, t->privacy_unknown };
        h = fnv(h, fl, sizeof(fl));
    }
    a->fp = h;
}

/* ---- wording ---- */

const char *zw_tx_type_word(const struct zw_tx *t)
{
    if (t->expired) return "Expired";
    switch (t->kind) {
    case ZW_TX_SENT: return "Sent";
    case ZW_TX_RECEIVED: return "Received";
    case ZW_TX_MATURING: return "Mined (maturing)";
    case ZW_TX_MINED: return "Mined";
    default: return t->cat[0] ? t->cat : "Other";
    }
}

/* PrivacyBadgeDelegate::extractAddress: "label (address)" gives the part in the last "(...)". */
static void extract_address(const char *s, char *out, size_t cap)
{
    const char *open = strrchr(s, '('), *close = strrchr(s, ')');
    if (open && close && close > open) snprintf(out, cap, "%.*s", (int)(close - open - 1), open + 1);
    else zw_copy(out, cap, s);
}

/* PrivacyBadgeDelegate::classify: checksum-free prefix path (a display badge). A
 * send to a transparent address is a red De-shield only when the money came
 * from a shielded address; the wallet's own transparent history stays PUBLIC. */
enum gui_style zw_tx_pill(const struct zw_tx *t, const char **label)
{
    char a[ZW_ACT_ADDR];
    if (t->privacy_unknown) { *label = NULL; return GS_BODY; }
    if (t->public_hint) { *label = "PUBLIC"; return GS_PILL_PUBLIC; }
    extract_address(t->addr, a, sizeof(a));
    if (!t->addr[0]) {
        *label = "Private";
        return GS_PILL_PRIVATE;
    }
    if (!a[0]) { *label = NULL; return GS_BODY; }
    if (a[0] == 'z' || a[0] == 'Z') {
        bool sprout = (a[1] == 'c' || a[1] == 'C');
        *label = sprout ? "Private (legacy)" : "Private";
        return GS_PILL_PRIVATE;
    }
    if (a[0] == 't' || a[0] == 'T') {
        if (t->kind == ZW_TX_SENT && !t->expired && t->from_shielded) {
            *label = "De-shield";
            return GS_PILL_DESHIELD;
        }
        *label = "PUBLIC";
        return GS_PILL_PUBLIC;
    }
    *label = NULL;
    return GS_BODY;
}

static bool local_tm(int64_t when, struct tm *out)
{
    time_t tt = (time_t)when;
#if defined(_WIN32)
    return localtime_s(out, &tt) == 0;
#else
    return localtime_r(&tt, out) != NULL;
#endif
}

/* QDateTime::toString(): "ddd MMM d hh:mm:ss yyyy", English names. */
static void tx_date(int64_t when, char *buf, size_t cap, bool long_form)
{
    static const char wd[7][4] = {"Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"};
    static const char mon[12][4] = {"Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct",
                                    "Nov", "Dec"};
    struct tm tmv;
    if (when <= 0 || !local_tm(when, &tmv)) { zw_copy(buf, cap, long_form ? "unknown" : "-"); return; }
    if (long_form)
        snprintf(buf, cap, "%s %s %d %02d:%02d:%02d %d", wd[tmv.tm_wday % 7], mon[tmv.tm_mon % 12], tmv.tm_mday,
                 tmv.tm_hour, tmv.tm_min, tmv.tm_sec, tmv.tm_year + 1900);
    else
        snprintf(buf, cap, "%04d-%02d-%02d %02d:%02d", tmv.tm_year + 1900, tmv.tm_mon + 1, tmv.tm_mday,
                 tmv.tm_hour, tmv.tm_min);
}

void zw_tx_date(int64_t when, char *buf, size_t cap) { tx_date(when, buf, cap, false); }
void zw_tx_date_long(int64_t when, char *buf, size_t cap) { tx_date(when, buf, cap, true); }
/* ---- memo ---- */

static bool printable_text(const char *s, size_t n)
{
    for (size_t i = 0; i < n; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c < 0x20 && c != '\n' && c != '\r' && c != '\t') return false;
        if (c == 0x7f) return false;
    }
    return gui_utf8_valid(s, n);
}

static bool blank(const char *s, size_t n)
{
    for (size_t i = 0; i < n; i++)
        if (s[i] != ' ' && s[i] != '\t' && s[i] != '\n' && s[i] != '\r') return false;
    return true;
}

/* z_listreceivedbyaddress "memo" (hex). beta13: "f600..." is no memo; otherwise the
 * bytes up to the first NUL are the text, an empty or blank text is no memo. When the
 * bytes are not text the memo is the raw hex (trailing padding removed). */
bool zw_act_decode_memo(const char *hex, char *out, size_t cap, bool *is_hex)
{
    *is_hex = false;
    out[0] = 0;
    uint8_t raw[512];
    size_t n;
    if (!strncmp(hex, "f600", 4) || !zcl_hex_decode_n(hex, raw, sizeof(raw), &n)) return false;
    size_t text = 0;
    while (text < n && raw[text]) text++;
    if (printable_text((const char *)raw, text)) {
        if (blank((const char *)raw, text) || text + 1 > cap) return false;
        memcpy(out, raw, text);
        out[text] = 0;
        return true;
    }
    size_t end = n;
    while (end && (raw[end - 1] == 0 || raw[end - 1] == 0xf6)) end--;
    if (!end || end * 2 + 1 > cap) return false;
    zcl_hex_encode(raw, end, out);
    *is_hex = true;
    return true;
}

/* Shape of a Sapling or Sprout z-address (the bech32/base58 checksum belongs to
 * the Send lane's validator; here it only decides whether to offer "Reply to"). */
static bool z_address_shape(const char *s)
{
    size_t n = strlen(s);
    if (s[0] != 'z' || strspn(s, "abcdefghijklmnopqrstuvwxyz0123456789") != n) return false;
    if (!strncmp(s, "zs", 2)) return n == 78;
    if (!strncmp(s, "ziron1", 6)) return n == 81;
    if (!strncmp(s, "zironsapling1", 13)) return n == 88;
    if (!strncmp(s, "ztestsapling", 12) || !strncmp(s, "zregtestsapling", 15)) return n > 80;
    return n == 95;
}

/* mainwindow.cpp: lastWord = the text after the memo's last line break. */
bool zw_tx_memo_reply(const char *memo, char *addr, size_t cap)
{
    size_t len = strlen(memo), end = len;
    while (end && strchr(" \t\r\n", memo[end - 1])) end--;
    size_t start = 0;
    for (size_t i = 0; i < end; i++)
        if (memo[i] == '\n' || memo[i] == '\r') start = i + 1;
    size_t n = len - start;
    if (n == 0 || n >= ZW_ACT_ADDR || n >= cap) return false;
    char w[ZW_ACT_ADDR];
    memcpy(w, memo + start, n);
    w[n] = 0;
    if (!z_address_shape(w)) return false;
    zw_copy(addr, cap, w);
    return true;
}

/* ---- amounts ---- */

/* Node amounts are decimal coins, signed in history. Bounded; one rounding at the edge. */
bool zw_act_signed_amount(const struct json_value *v, int64_t *zat)
{
    if (!v) return false;
    if (v->type == JSON_REAL) {
        double d = v->val.d;
        if (!(d > -21000000.0 && d < 21000000.0)) return false;
        *zat = (int64_t)llround(d * 1e8);
        return true;
    }
    if (v->type == JSON_INT) {
        if (v->val.i < -21000000 || v->val.i > 21000000) return false;
        *zat = v->val.i * 100000000;
        return true;
    }
    return false;
}

/* ---- CSV (File > Export transactions) ---- */

struct csv_out { char *buf; size_t cap, len; bool full; };

static void csv_put(struct csv_out *o, char c)
{
    if (o->len + 1 < o->cap) o->buf[o->len++] = c;
    else o->full = true;
}

static void csv_text(struct csv_out *o, const char *s)
{
    for (; *s; s++) csv_put(o, *s);
}

/* One quoted cell. A spreadsheet runs a cell that starts with = + - @ as a formula:
 * text the sender controls (address, memo) gets a leading apostrophe. Quotes double. */
static void csv_cell(struct csv_out *o, const char *s, bool guard)
{
    csv_put(o, '"');
    if (guard && s[0] && strchr("=+-@\t\r", s[0])) csv_put(o, '\'');
    for (; *s; s++) {
        if (*s == '"') csv_put(o, '"');
        csv_put(o, *s);
    }
    csv_put(o, '"');
}

static void csv_row(struct csv_out *o, const struct zw_activity *a, const struct zw_tx *t, bool testnet)
{
    char d[32], amt[48];
    zw_tx_date(t->time, d, sizeof(d));
    zw_amount_format_net(t->zat, amt, sizeof(amt), testnet);
    csv_cell(o, zw_tx_type_word(t), true);
    csv_put(o, ',');
    csv_cell(o, t->addr[0] ? t->addr : "(Shielded)", true);
    csv_put(o, ',');
    csv_cell(o, d, false);
    csv_put(o, ',');
    csv_cell(o, amt, false);
    csv_put(o, ',');
    csv_cell(o, zw_act_memo(a, t), true);
    csv_put(o, '\n');
}

/* Fills buf (always NUL terminated) and returns the length; a full buffer stops at a row. */
size_t zw_activity_csv(const struct zw_activity *a, bool testnet, char *buf, size_t cap)
{
    if (!cap) return 0;
    struct csv_out o = { buf, cap, 0, false };
    csv_text(&o, "\"Type\",\"Address\",\"Date/Time\",\"Amount\",\"Memo\"\n");
    for (size_t i = 0; a && i < a->n && !o.full; i++) {
        size_t mark = o.len;
        csv_row(&o, a, &a->rows[i], testnet);
        if (o.full) o.len = mark;
    }
    buf[o.len] = 0;
    return o.len;
}

bool zw_activity_complete(const struct zw_activity *a)
{
    return a && !a->more && !a->partial && !a->cut && !a->shielded_unavailable;
}

/* The same rows streamed to a file: no row is held in memory twice. */
bool zw_activity_csv_write(struct platform_private_file *file, const struct zw_model *m)
{
    const struct zw_activity *a = m->act;
    static const char head[] = "\"Type\",\"Address\",\"Date/Time\",\"Amount\",\"Memo\"\n";
    char buf[8192]; /* one row: a memo is at most 1100 bytes, an address 255, quotes may double them */
    char batch[32768];
    memcpy(batch, head, sizeof(head) - 1);
    size_t used = sizeof(head) - 1;
    uint64_t offset = 0;
    for (size_t i = 0; i < a->n; i++) {
        struct csv_out o = { buf, sizeof(buf), 0, false };
        csv_row(&o, a, &a->rows[i], zw_test_coin_units(m));
        if (o.full) return false;
        if (o.len > sizeof(batch) - used) {
            if (!platform_private_file_write_at(file, batch, used, offset)) return false;
            offset += used;
            used = 0;
        }
        memcpy(batch + used, buf, o.len);
        used += o.len;
    }
    return platform_private_file_write_at(file, batch, used, offset);
}

bool zw_activity_export_name(char *name, size_t cap)
{
    struct tm tmv;
    if (!local_tm((int64_t)time(NULL), &tmv)) return false;
    int n = snprintf(name, cap, "zclassic-transactions-%04d%02d%02d.csv",
                     tmv.tm_year + 1900, tmv.tm_mon + 1, tmv.tm_mday);
    return n > 0 && (size_t)n < cap;
}

/* ---- model glue ---- */

/* A worker result for the Activity query. Errors never touch the connection
 * state (Home's queries own that): they only mark the page, keeping the last
 * good rows on screen. */
bool zw_activity_apply(struct zw_model *m, struct zw_result *r)
{
    zw_q_activity_done(r->generation);
    if (r->err != ZW_OK) {
        bool changed = !m->av.failed;
        m->av.failed = true;
        m->av.loading = false;
        snprintf(m->av.err, sizeof(m->av.err), "Couldn't load your transactions (%.60s). %s",
                 r->rpc.message[0] ? r->rpc.message : "the node did not answer",
                 m->act ? "Showing the last list." : "Trying again shortly.");
        return changed;
    }
    bool changed = m->av.failed || !m->av.loaded || r->act;
    m->av.failed = false;
    m->av.loaded = true;
    m->av.loading = false;
    if (r->act) {
        zw_activity_free(m->act);
        m->act = r->act;
        r->act = NULL;
        zw_activity_refilter(m);
        if (m->act->cut) {
            m->av.want = m->act->scanned;
            zw_q_activity_sync_want(m->act->scanned);
        }
    }
    return changed;
}
