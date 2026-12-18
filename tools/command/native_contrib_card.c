/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: render the shareable volunteer impact card (pure-ASCII boxed
 * layout or GitHub/Telegram Markdown) into a caller buffer. Pure C23,
 * Win32-portable, no allocation, no VLAs. */
#include "command/native_contrib_card.h"

#include <stdarg.h>
#include <stdio.h>
#include <string.h>

/* Inner card columns; one boxed line is exactly 74 bytes with borders. */
enum { ZCL_CCARD_INNER = 70, ZCL_CCARD_ROW = 192, ZCL_CCARD_TIER_MAX = 5 };

static const char k_cc_join[] = "z23 contrib probe && z23 contrib init";
static const char *const k_cc_tiers[] = { "Scout", "Contributor",
    "Builder", "Architect", "Core Guardian", "Centurion" };
/* Landed-slice floors and next-tier thresholds, indexed by tier. */
static const int k_cc_floor[] = { 0, 3, 15, 50, 100, 300 };
static const int k_cc_next[] = { 3, 15, 50, 100, 300, 0 };

struct cc_w {
    char *p;
    size_t cap;
    size_t n;
    int bad;
};

/* Data bytes land only while a trailing NUL still fits; n counts the
 * exact full length so truncation stays detectable. */
static void cc_putc(struct cc_w *w, char c)
{
    if (w->n + 1 < w->cap)
        w->p[w->n] = c;
    w->n++;
}

static void cc_puts(struct cc_w *w, const char *s)
{
    while (*s)
        cc_putc(w, *s++);
}

static void cc_border(struct cc_w *w)
{
    int i;
    cc_putc(w, '+');
    for (i = 0; i < ZCL_CCARD_INNER + 2; i++)
        cc_putc(w, '-');
    cc_puts(w, "+\n");
}

/* One boxed row, wrapped at the inner width so every emitted line is
 * exactly 74 bytes; hard-breaks (proof rows carry no spaces). */
static void cc_box_row(struct cc_w *w, const char *text)
{
    size_t len = strlen(text), off = 0;
    do {
        size_t take = len - off, i;
        cc_puts(w, "| ");
        if (take > (size_t)ZCL_CCARD_INNER) {
            size_t j = ZCL_CCARD_INNER;
            while (j > 0 && text[off + j - 1] != ' ')
                j--;
            take = j >= 24 ? j : (size_t)ZCL_CCARD_INNER;
        }
        for (i = 0; i < take; i++)
            cc_putc(w, text[off + i]);
        for (i = take; i < (size_t)ZCL_CCARD_INNER; i++)
            cc_putc(w, ' ');
        cc_puts(w, " |\n");
        off += take;
    } while (off < len);
}

/* Stages one formatted line, then boxes it or emits it flat. */
static void cc_linef(struct cc_w *w, int boxed, const char *fmt, ...)
{
    char row[ZCL_CCARD_ROW];
    va_list ap;
    int n;
    va_start(ap, fmt);
    n = vsnprintf(row, sizeof row, fmt, ap);
    va_end(ap);
    if (n < 0 || (size_t)n >= sizeof row)
        w->bad = 1;
    else if (boxed)
        cc_box_row(w, row);
    else
        cc_puts(w, row);
}

/* Markdown control bytes: dropped from cells and links so an untrusted
 * handle can never break the layout or forge a link. */
static int cc_md_drop(char c)
{
    return c == '|' || c == '`' || c == '[' || c == ']' ||
           c == '(' || c == ')';
}

/* Copies src into dst dropping control/non-printable bytes and, when md,
 * the Markdown control bytes; cap is the shared field size. */
static void cc_san(char *dst, size_t cap, const char *src, int md)
{
    size_t i, o = 0;
    if (cap < 2)
        return;
    dst[0] = '\0';
    for (i = 0; i + 1 < cap && src[i] != '\0'; i++) {
        char c = src[i];
        if (c < 0x20 || c >= 0x7f)
            continue;
        if (md && cc_md_drop(c))
            continue;
        dst[o++] = c;
    }
    dst[o] = '\0';
}

/* Exactly 64 lowercase hex digits plus a NUL inside the 65-byte field. */
static int cc_key_ok(const char *key)
{
    int i;
    for (i = 0; i < 64; i++) {
        char c = key[i];
        if ((c < '0' || c > '9') && (c < 'a' || c > 'f'))
            return 0;
    }
    return key[64] == '\0';
}

/* A clean https URL: printable ASCII, no whitespace, no link-breaking
 * bytes; max is the field size so the scan stays in bounds. */
static int cc_url_ok(const char *url, size_t max)
{
    size_t i, n = 0;
    if (strncmp(url, "https://", 8) != 0)
        return 0;
    while (n + 1 < max && url[n] != '\0')
        n++;
    if (url[n] != '\0' || n < 9)
        return 0;
    for (i = 8; i < n; i++) {
        char c = url[i];
        if (c < 0x21 || c >= 0x7f || cc_md_drop(c))
            return 0;
    }
    return 1;
}

/* Validated proof base URL: the default when empty, NULL when refused. */
static const char *cc_base(const struct zcl_contrib_card_input *in)
{
    const char *base;
    if (in->tier < 0 || in->tier > ZCL_CCARD_TIER_MAX ||
        in->area_count > 4 || in->driver_count > 4)
        return NULL;
    base = in->proof_base_url;
    if (base[0] == '\0')
        return ZCL_CCARD_PROOF_BASE_URL;
    return cc_url_ok(base, sizeof in->proof_base_url) ? base : NULL;
}

/* Display counts never render below zero. */
static int64_t cc_cl(int64_t v)
{
    return v < 0 ? 0 : v;
}

/* Progress toward the next tier, 0..100; tier 5 is complete. */
static int cc_tier_pct(int tier, int landed)
{
    int lo = k_cc_floor[tier], hi = k_cc_next[tier];
    if (hi <= 0)
        return 100;
    if (landed < lo)
        landed = lo;
    if (landed > hi)
        landed = hi;
    return (landed - lo) * 100 / (hi - lo);
}

/* out must hold 13 bytes: "[######----]". */
static void cc_bar(char *out, int pct)
{
    int fill = (pct + 5) / 10, i;
    out[0] = '[';
    for (i = 1; i <= 10; i++)
        out[i] = i <= fill ? '#' : '-';
    out[11] = ']';
    out[12] = '\0';
}

/* 45s -> "45s", 240s -> "4m", 7200s -> "2h". */
static void cc_med(char *out, size_t cap, int64_t s)
{
    if (s < 60)
        snprintf(out, cap, "%llds", (long long)cc_cl(s));
    else if (s < 3600)
        snprintf(out, cap, "%lldm", (long long)(cc_cl(s) / 60));
    else
        snprintf(out, cap, "%lldh", (long long)(cc_cl(s) / 3600));
}

/* Sanitized handle, the abcd..ef01 fingerprint when it is empty, or
 * "volunteer". */
static void cc_name(char *out, size_t cap, const char *handle,
                    const char *key, int md)
{
    char h[33];
    cc_san(h, sizeof h, handle, md);
    if (h[0] != '\0') {
        snprintf(out, cap, "%s", h);
        return;
    }
    if (cc_key_ok(key))
        snprintf(out, cap, "%.4s..%.4s", key, key + 60);
    else
        snprintf(out, cap, "volunteer");
}

static void cc_ascii(struct cc_w *w, const struct zcl_contrib_card_input *in,
                     const char *base)
{
    char name[40], bar[13], saved[40], med[24], d[16], a[24];
    size_t i;
    int pct = cc_tier_pct(in->tier, in->landed_slices);
    cc_name(name, sizeof name, in->handle, in->pubkey_hex, 0);
    cc_bar(bar, pct);
    cc_border(w);
    cc_linef(w, 1, " Z23 VOLUNTEER IMPACT CARD");
    cc_box_row(w, "");
    if (in->tier < ZCL_CCARD_TIER_MAX)
        cc_linef(w, 1, " %s  %s  %s %d%% to %s", name,
                 k_cc_tiers[in->tier], bar, pct, k_cc_tiers[in->tier + 1]);
    else
        cc_linef(w, 1, " %s  %s  %s %d%%", name, k_cc_tiers[in->tier],
                 bar, pct);
    cc_box_row(w, "");
    cc_linef(w, 1, " Landed: %d   First-try: %d%%   Streak: %dd",
             (int)cc_cl(in->landed_slices), (int)cc_cl(in->first_try_pct),
             (int)cc_cl(in->current_streak_days));
    saved[0] = '\0';
    if (in->est_minutes_saved >= 60)
        snprintf(saved, sizeof saved, ", ~%lldh saved",
                 (long long)(in->est_minutes_saved / 60));
    cc_linef(w, 1, " Impact: +%lld assertions, %lld defects, %lld repros%s",
             (long long)cc_cl(in->assertions_added),
             (long long)cc_cl(in->defects_resolved),
             (long long)cc_cl(in->commons_repros), saved);
    if (in->area_count > 0 || in->driver_count > 0)
        cc_box_row(w, "");
    if (in->area_count > 0) {
        cc_linef(w, 1, " Areas:");
        for (i = 0; i < in->area_count; i++) {
            cc_san(a, sizeof a, in->areas[i].area, 0);
            cc_linef(w, 1, "   %-16s %d landed   %d assertions", a,
                     (int)cc_cl(in->areas[i].landed),
                     (int)cc_cl(in->areas[i].assertions));
        }
    }
    if (in->driver_count > 0) {
        cc_linef(w, 1, " Drivers:");
        for (i = 0; i < in->driver_count; i++) {
            cc_san(d, sizeof d, in->drivers[i].driver, 0);
            cc_med(med, sizeof med, in->drivers[i].median_s);
            cc_linef(w, 1, "   %-12s %d landed   %s median", d,
                     (int)cc_cl(in->drivers[i].landed), med);
        }
    }
    /* Proof (valid key only): base URL row plus one full ?key=<64hex>
     * row; then the join command. */
    if (cc_key_ok(in->pubkey_hex)) {
        cc_box_row(w, "");
        cc_linef(w, 1, " Proof: %s", base);
        cc_linef(w, 1, " ?key=%s", in->pubkey_hex);
    }
    cc_box_row(w, "");
    cc_linef(w, 1, " Join : %s", k_cc_join);
    cc_border(w);
}

static void cc_markdown(struct cc_w *w,
                        const struct zcl_contrib_card_input *in,
                        const char *base)
{
    char name[40], bar[13], saved[40], med[24], d[16];
    size_t i;
    int pct = cc_tier_pct(in->tier, in->landed_slices);
    cc_name(name, sizeof name, in->handle, in->pubkey_hex, 1);
    cc_bar(bar, pct);
    cc_puts(w, "### Z23 Impact Card - ");
    cc_puts(w, name);
    if (in->tier < ZCL_CCARD_TIER_MAX)
        cc_linef(w, 0, "\n\n**Tier:** %s - %s %d%% to %s\n\n",
                 k_cc_tiers[in->tier], bar, pct, k_cc_tiers[in->tier + 1]);
    else
        cc_linef(w, 0, "\n\n**Tier:** %s - %s %d%%\n\n",
                 k_cc_tiers[in->tier], bar, pct);
    cc_puts(w, "| Landed | First-try | Streak | Assertions | Defects |"
               " Repros | Saved |\n");
    cc_puts(w, "| ---: | ---: | ---: | ---: | ---: | ---: | ---: |\n");
    if (in->est_minutes_saved >= 60)
        snprintf(saved, sizeof saved, "~%lldh",
                 (long long)(in->est_minutes_saved / 60));
    else
        snprintf(saved, sizeof saved, "-");
    cc_linef(w, 0, "| %d | %d%% | %dd | +%lld | %lld | %lld | %s |\n\n",
             (int)cc_cl(in->landed_slices), (int)cc_cl(in->first_try_pct),
             (int)cc_cl(in->current_streak_days),
             (long long)cc_cl(in->assertions_added),
             (long long)cc_cl(in->defects_resolved),
             (long long)cc_cl(in->commons_repros), saved);
    if (in->area_count > 0) {
        char a[24];
        cc_puts(w, "| Area | Landed | Assertions |\n");
        cc_puts(w, "| --- | ---: | ---: |\n");
        for (i = 0; i < in->area_count; i++) {
            cc_san(a, sizeof a, in->areas[i].area, 1);
            cc_linef(w, 0, "| %s | %d | %d |\n", a,
                     (int)cc_cl(in->areas[i].landed),
                     (int)cc_cl(in->areas[i].assertions));
        }
        cc_puts(w, "\n");
    }
    if (in->driver_count > 0) {
        cc_puts(w, "| Driver | Landed | Median |\n");
        cc_puts(w, "| --- | ---: | ---: |\n");
        for (i = 0; i < in->driver_count; i++) {
            cc_san(d, sizeof d, in->drivers[i].driver, 1);
            cc_med(med, sizeof med, in->drivers[i].median_s);
            cc_linef(w, 0, "| %s | %d | %s |\n", d,
                     (int)cc_cl(in->drivers[i].landed), med);
        }
        cc_puts(w, "\n");
    }
    /* The verified deep link is written piecewise so a long base URL
     * never passes through the bounded line staging buffer. */
    if (cc_key_ok(in->pubkey_hex)) {
        cc_puts(w, "[Verify on Z23 Explorer](");
        cc_puts(w, base);
        cc_puts(w, "?key=");
        cc_puts(w, in->pubkey_hex);
        cc_puts(w, ")\n\n");
    }
    cc_puts(w, "Join Z23:\n\n```\n");
    cc_puts(w, k_cc_join);
    cc_puts(w, "\n```\n");
}

size_t zcl_contrib_card_format(const struct zcl_contrib_card_input *in,
                               enum zcl_contrib_card_format fmt,
                               char *out, size_t cap)
{
    struct cc_w w;
    const char *base;
    if (!out)
        return 0;
    out[0] = '\0';
    if (!in || cap < 2)
        return 0;
    if (fmt != ZCL_CCARD_ASCII && fmt != ZCL_CCARD_MARKDOWN)
        return 0;
    base = cc_base(in);
    if (!base)
        return 0;
    w.p = out;
    w.cap = cap;
    w.n = 0;
    w.bad = 0;
    if (fmt == ZCL_CCARD_ASCII)
        cc_ascii(&w, in, base);
    else
        cc_markdown(&w, in, base);
    if (w.bad || w.n >= w.cap) {
        out[0] = '\0';
        return 0;
    }
    out[w.n] = '\0';
    return w.n;
}
