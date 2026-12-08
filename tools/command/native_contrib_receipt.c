/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: render the verified impact receipt and Markdown badge.
 * Pure C23, pure ASCII, no allocation, no VLAs, Win32-portable. */
#include "command/native_contrib_receipt.h"

#include <inttypes.h>
#include <stdio.h>
#include <string.h>

enum { CR_WIDE = 72 };

struct cr_w { char *p; size_t cap; size_t n; int bad; };

static size_t cr_len(const char *s)
{
    size_t n = 0;
    while (s[n] != '\0') n++;
    return n;
}

static int cr_hex_char(char c)
{ return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'); }

static int cr_slug_char(char c)
{ return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-'; }

static int cr_fit(int n, size_t cap)
{ return n >= 0 && (size_t)n < cap; }

static void cr_raw(struct cr_w *w, const char *s)
{
    size_t i = 0;
    while (s[i] != '\0') {
        if (w->n + 1 < w->cap) w->p[w->n] = s[i];
        w->n++;
        i++;
    }
}

static int cr_finish(struct cr_w *w, char *out, size_t *written_out)
{
    if (w->bad || w->n + 1 > w->cap) {
        if (w->cap > 0 && out != NULL) out[0] = '\0';
        if (written_out != NULL) *written_out = 0;
        return 0;
    }
    out[w->n] = '\0';
    if (written_out != NULL) *written_out = w->n;
    return 1;
}

/* kind 0 is lowercase hex. kind 1 is a mission slug. cap includes the NUL. */
static int cr_span(const char *s, int cap, int lo, int hi, int kind)
{
    int n = 0;
    if (s == NULL || cap < lo + 1) return 0;
    while (n < cap && s[n] != '\0') {
        int ok = kind == 0 ? cr_hex_char(s[n]) : cr_slug_char(s[n]);
        if (!ok) return 0;
        n++;
    }
    if (n >= cap || s[n] != '\0') return 0;
    return n >= lo && n <= hi;
}

static int cr_opt_hex(const char *s, int cap)
{
    if (s == NULL || cap < 2) return 0;
    if (s[0] == '\0') return 1;
    return cr_span(s, cap, 64, 64, 0);
}

static int cr_input_ok(const struct zcl_contrib_receipt_input *in)
{
    if (in == NULL) return 0;
    if (!cr_span(in->commit_oid, (int)sizeof in->commit_oid, 8, 40, 0) ||
        !cr_span(in->mission_id, (int)sizeof in->mission_id, 1, 31, 1) ||
        !cr_span(in->author_pubkey, (int)sizeof in->author_pubkey, 64, 64, 0))
        return 0;
    if (!cr_opt_hex(in->reviewer_pubkey, (int)sizeof in->reviewer_pubkey) ||
        !cr_opt_hex(in->verifier_pubkeys[0], (int)sizeof in->verifier_pubkeys[0]) ||
        !cr_opt_hex(in->verifier_pubkeys[1], (int)sizeof in->verifier_pubkeys[1]))
        return 0;
    return in->first_try_land_bps <= 10000u;
}

static void cr_box_line(struct cr_w *w, const char *text, size_t len)
{
    char line[75];
    size_t i;
    if (len > (size_t)CR_WIDE) { w->bad = 1; len = (size_t)CR_WIDE; }
    line[0] = '|';
    for (i = 0; i < (size_t)CR_WIDE; i++)
        line[1 + i] = (i < len) ? text[i] : ' ';
    line[73] = '|';
    line[74] = '\0';
    cr_raw(w, line);
    cr_raw(w, "\n");
}

static void cr_box_wrap(struct cr_w *w, const char *text)
{
    size_t len = cr_len(text);
    size_t off = 0;
    if (len == 0) return;
    while (off < len) {
        size_t take = len - off;
        size_t br = 0;
        if (take > (size_t)CR_WIDE) {
            br = (size_t)CR_WIDE;
            while (br > 0 && text[off + br - 1] != ' ') br--;
            take = (br >= 16) ? br : (size_t)CR_WIDE;
        }
        cr_box_line(w, text + off, take);
        off += take;
    }
}

static void cr_border(struct cr_w *w)
{
    char line[75];
    int i;
    line[0] = '+';
    for (i = 1; i <= CR_WIDE; i++) line[i] = '-';
    line[73] = '+';
    line[74] = '\0';
    cr_raw(w, line);
    cr_raw(w, "\n");
}

static uint64_t cr_tenths(uint32_t num, uint32_t den)
{
    uint64_t n, d;
    if (den == 0) return 0;
    n = (uint64_t)num * 1000ull;
    d = (uint64_t)den;
    return (n + d / 2ull) / d;
}

static int cr_pct(char *dst, size_t cap, uint64_t tenths)
{
    uint64_t whole = tenths / 10u;
    uint64_t frac = tenths % 10u;
    int n = snprintf(dst, cap, "%" PRIu64 ".%" PRIu64 "%%", whole, frac);
    return cr_fit(n, cap);
}

static void cr_bar(char *dst, uint32_t cleared, uint32_t total)
{
    uint32_t fill = 0, i;
    uint64_t scaled = 0;
    if (total > 0) {
        scaled = ((uint64_t)cleared * 24ull + (uint64_t)total / 2ull) / (uint64_t)total;
        if (scaled > 24ull) scaled = 24ull;
        fill = (uint32_t)scaled;
    }
    dst[0] = '[';
    for (i = 0; i < 24u; i++) dst[1u + i] = (i < fill) ? '#' : '.';
    dst[25] = ']';
    dst[26] = '\0';
}

static int cr_sign(char *dst, size_t cap, int64_t v)
{
    int n = v < 0 ? snprintf(dst, cap, "%" PRId64, v)
                  : snprintf(dst, cap, "+%" PRId64, v);
    return cr_fit(n, cap);
}

static void cr_key_short(char *dst, const char *key)
{
    dst[0] = key[0]; dst[1] = key[1]; dst[2] = key[2]; dst[3] = key[3];
    dst[4] = '.'; dst[5] = '.';
    dst[6] = key[60]; dst[7] = key[61]; dst[8] = key[62]; dst[9] = key[63];
    dst[10] = '\0';
}

static int cr_head(char *dst, size_t cap, const struct zcl_contrib_receipt_input *in)
{
    char oid[9];
    int i, n;
    for (i = 0; i < 8; i++) oid[i] = in->commit_oid[i];
    oid[8] = '\0';
    n = in->attempt_number == 1
        ? snprintf(dst, cap, " Z23 VERIFIED IMPACT RECEIPT  %s (1st)", oid)
        : snprintf(dst, cap, " Z23 VERIFIED IMPACT RECEIPT  %s", oid);
    return cr_fit(n, cap);
}

static int cr_progress(char *dst, size_t cap, const struct zcl_contrib_receipt_input *in)
{
    char bar[28], pct[32];
    int n;
    memset(bar, 0, sizeof bar);
    pct[0] = '\0';
    cr_bar(bar, in->mission_cleared, in->mission_total);
    if (!cr_pct(pct, sizeof pct, cr_tenths(in->mission_cleared, in->mission_total)))
        return 0;
    n = snprintf(dst, cap, " %s %" PRIu32 "/%" PRIu32 " (%s)",
                 bar, in->mission_cleared, in->mission_total, pct);
    return cr_fit(n, cap);
}

static int cr_share(char *dst, size_t cap, const struct zcl_contrib_receipt_input *in)
{
    char pct[32];
    int n;
    pct[0] = '\0';
    if (!cr_pct(pct, sizeof pct,
                cr_tenths(in->volunteer_mission_cleared, in->mission_total)))
        return 0;
    n = snprintf(dst, cap, " %" PRIu32 "/%" PRIu32 " blockers (%s of mission)",
                 in->volunteer_mission_cleared, in->mission_total, pct);
    return cr_fit(n, cap);
}

static int cr_deltas(char *dst, size_t cap, const struct zcl_contrib_receipt_input *in)
{
    char w[24], a[24], b[32], s[32];
    int n;
    w[0] = a[0] = b[0] = s[0] = '\0';
    if (!cr_sign(w, sizeof w, (int64_t)in->win32_cards_cleared) ||
        !cr_sign(a, sizeof a, (int64_t)in->assertions_added) ||
        !cr_sign(b, sizeof b, in->binary_bytes_delta) ||
        !cr_sign(s, sizeof s, in->sync_ms_delta))
        return 0;
    n = snprintf(dst, cap, " %s Win32 | %s assertions | %s B binary | %s ms sync",
                 w, a, b, s);
    return cr_fit(n, cap);
}

static int cr_eff(char *dst, size_t cap, const struct zcl_contrib_receipt_input *in)
{
    char kind[16], pct[16];
    int n;
    uint8_t attempt = in->attempt_number;
    kind[0] = pct[0] = '\0';
    if (attempt == 1) n = snprintf(kind, sizeof kind, "1st-try");
    else if (attempt == 2) n = snprintf(kind, sizeof kind, "2nd-try");
    else if (attempt == 3) n = snprintf(kind, sizeof kind, "3rd-try");
    else n = snprintf(kind, sizeof kind, "try %u", (unsigned)attempt);
    if (!cr_fit(n, sizeof kind)) return 0;
    if (!cr_pct(pct, sizeof pct, ((uint64_t)in->first_try_land_bps + 5ull) / 10ull))
        return 0;
    n = snprintf(dst, cap, " %" PRIu32 " tok (%s) | %s 1st-try | %" PRIu32 "d streak",
                 in->effective_tokens, kind, pct, in->active_streak_days);
    return cr_fit(n, cap);
}

/* second receives Reviewer when joining it would pass 72 columns. */
static int cr_roles(char *main_row, size_t mcap, char *second, size_t scap,
                    const struct zcl_contrib_receipt_input *in)
{
    char author[12], v0[12], v1[12], rev[12], body[140];
    const char *one;
    int n, nv = 0;
    author[0] = v0[0] = v1[0] = rev[0] = body[0] = second[0] = '\0';
    cr_key_short(author, in->author_pubkey);
    if (in->verifier_pubkeys[0][0] != '\0') {
        cr_key_short(v0, in->verifier_pubkeys[0]); nv++;
    }
    if (in->verifier_pubkeys[1][0] != '\0') {
        cr_key_short(v1, in->verifier_pubkeys[1]); nv++;
    }
    one = v0[0] != '\0' ? v0 : v1;
    if (nv == 2)
        n = snprintf(body, sizeof body, " Author %s | CPU-Verify %s, %s", author, v0, v1);
    else if (nv == 1)
        n = snprintf(body, sizeof body, " Author %s | CPU-Verify %s", author, one);
    else
        n = snprintf(body, sizeof body, " Author %s", author);
    if (!cr_fit(n, sizeof body)) return 0;
    if (in->reviewer_pubkey[0] != '\0') {
        cr_key_short(rev, in->reviewer_pubkey);
        if ((size_t)n + 22u <= (size_t)CR_WIDE) {
            n = snprintf(main_row, mcap, "%s | Reviewer %s", body, rev);
            return cr_fit(n, mcap);
        }
        n = snprintf(second, scap, " Reviewer %s", rev);
        if (!cr_fit(n, scap)) return 0;
    }
    n = snprintf(main_row, mcap, "%s", body);
    return cr_fit(n, mcap);
}

bool zcl_contrib_receipt_format_ascii(const struct zcl_contrib_receipt_input *in,
                                      char *out, size_t out_cap, size_t *written_out)
{
    struct cr_w w;
    char head[80], mission[40], prog[96], share[96], deltas[160];
    char eff[128], roles[160], extra[48], keyrow[80];
    int n, ok = 1;
    memset(&w, 0, sizeof w);
    head[0] = mission[0] = prog[0] = share[0] = deltas[0] = '\0';
    eff[0] = roles[0] = extra[0] = keyrow[0] = '\0';
    if (written_out != NULL) *written_out = 0;
    if (out == NULL || out_cap == 0) return false;
    out[0] = '\0';
    if (!cr_input_ok(in)) return false;
    if (!cr_head(head, sizeof head, in)) ok = 0;
    n = snprintf(mission, sizeof mission, " %s", in->mission_id);
    if (!cr_fit(n, sizeof mission) || !cr_progress(prog, sizeof prog, in) ||
        !cr_share(share, sizeof share, in) || !cr_deltas(deltas, sizeof deltas, in) ||
        !cr_eff(eff, sizeof eff, in) ||
        !cr_roles(roles, sizeof roles, extra, sizeof extra, in))
        ok = 0;
    n = snprintf(keyrow, sizeof keyrow, " ?key=%s", in->author_pubkey);
    if (!cr_fit(n, sizeof keyrow)) ok = 0;
    w.p = out; w.cap = out_cap; w.n = 0; w.bad = ok == 0;
    cr_border(&w);
    cr_box_wrap(&w, head);
    cr_box_wrap(&w, mission);
    cr_box_wrap(&w, prog);
    cr_box_wrap(&w, share);
    cr_box_wrap(&w, deltas);
    cr_box_wrap(&w, roles);
    cr_box_wrap(&w, extra);
    cr_box_wrap(&w, eff);
    cr_box_wrap(&w, " Proof: https://z23.sh/explorer/contrib");
    cr_box_wrap(&w, keyrow);
    cr_border(&w);
    cr_raw(&w, "https://z23.sh/explorer/contrib?key=");
    cr_raw(&w, in->author_pubkey);
    cr_raw(&w, "\n");
    return cr_finish(&w, out, written_out) != 0;
}

bool zcl_contrib_badge_markdown(const char *pubkey_hex, const char *mission_id,
                                char *out, size_t out_cap, size_t *written_out)
{
    struct cr_w w;
    int key_set, mission_set;
    memset(&w, 0, sizeof w);
    if (written_out != NULL) *written_out = 0;
    if (out == NULL || out_cap == 0) return false;
    out[0] = '\0';
    key_set = pubkey_hex != NULL && pubkey_hex[0] != '\0';
    mission_set = mission_id != NULL && mission_id[0] != '\0';
    if (!key_set && !mission_set) return false;
    if (key_set) {
        if (!cr_span(pubkey_hex, 65, 64, 64, 0)) return false;
    } else if (!cr_span(mission_id, 32, 1, 31, 1)) {
        return false;
    }
    w.p = out; w.cap = out_cap; w.n = 0; w.bad = 0;
    if (key_set) {
        cr_raw(&w, "[![Z23 Verified](https://z23.sh/api/v1/contrib/badge.svg?key=");
        cr_raw(&w, pubkey_hex);
        cr_raw(&w, ")](https://z23.sh/explorer/contrib?key=");
        cr_raw(&w, pubkey_hex);
        cr_raw(&w, ")");
    } else {
        cr_raw(&w, "[![Z23 Mission: ");
        cr_raw(&w, mission_id);
        cr_raw(&w, "](https://z23.sh/api/v1/contrib/badge.svg?mission=");
        cr_raw(&w, mission_id);
        cr_raw(&w, ")](https://z23.sh/explorer/contrib)");
    }
    return cr_finish(&w, out, written_out) != 0;
}
