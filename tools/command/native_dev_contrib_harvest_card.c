/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: stamp, fingerprint, and rank harvested volunteer cards. */
#include "command/native_dev_contrib_harvest_priv.h"

#include "base/hex.h"
#include "sha3/sha3.h"

#include <stdio.h>
#include <string.h>

static void hv_copy(char *dst, size_t cap, const char *src)
{
    size_t n;
    if (!dst || !cap) return;
    if (!src) src = "";
    n = strlen(src);
    if (n >= cap) n = cap - 1;
    memcpy(dst, src, n);
    dst[n] = '\0';
}


const char *zcl_harvest_signal_name(enum zcl_harvest_signal_kind kind)
{
    if (kind == ZCL_HARVEST_DOC_CLAIM_DRIFT) return "ZCL_HARVEST_DOC_CLAIM_DRIFT";
    if (kind == ZCL_HARVEST_PORTABILITY_HYGIENE)
        return "ZCL_HARVEST_PORTABILITY_HYGIENE";
    if (kind == ZCL_HARVEST_COVERAGE_GAP) return "ZCL_HARVEST_COVERAGE_GAP";
    if (kind == ZCL_HARVEST_PACKAGE_REPRO) return "ZCL_HARVEST_PACKAGE_REPRO";
    return "ZCL_HARVEST_COMPLEXITY_SPLIT";
}

const char *zcl_harvest_signal_key(enum zcl_harvest_signal_kind kind)
{
    if (kind == ZCL_HARVEST_DOC_CLAIM_DRIFT) return "doc_claim_drift";
    if (kind == ZCL_HARVEST_PORTABILITY_HYGIENE) return "portability_hygiene";
    if (kind == ZCL_HARVEST_COVERAGE_GAP) return "coverage_gap";
    if (kind == ZCL_HARVEST_PACKAGE_REPRO) return "package_repro";
    return "complexity_split";
}

static const char *hv_diff_m(int m)
{
    if (m <= 16) return "S";
    if (m <= 22) return "M";
    return "L";
}

static const struct {
    const char *pre;
    const char *area;
} hv_area_map[] = {
    {"docs/", "docs-claims"},
    {"platform/modules/sha3/", "crypto-tests"},
    {"platform/modules/mlkem/", "crypto-tests"},
    {"platform/modules/slhdsa/", "crypto-tests"},
    {"platform/modules/codec/", "codecs-parsers"},
    {"platform/modules/encoding/", "codecs-parsers"},
    {"platform/modules/json/", "codecs-parsers"},
    {"platform/modules/blobmerkle/", "codecs-parsers"},
    {"platform/modules/mmb/", "codecs-parsers"},
    {"engine/jobs/", "codecs-parsers"},
    {"engine/modules/storage/", "codecs-parsers"},
    {"engine/modules/chainlog/", "codecs-parsers"},
    {"platform/", "win32-portability"},
    {"contexts/commons/", "commons-packages"},
    {"tools/", "cli-ux"},
    {"apps/", "cli-ux"},
    {"engine/", "rest-api"},
};

static const char *hv_area(const char *path)
{
    size_t i;
    if (!path) return "review-audit";
    for (i = 0; i < sizeof hv_area_map / sizeof hv_area_map[0]; i++) {
        size_t n = strlen(hv_area_map[i].pre);
        if (strncmp(path, hv_area_map[i].pre, n) == 0)
            return hv_area_map[i].area;
    }
    return "review-audit";
}

static int hv_focus(char *dst, size_t cap, const char *path, int a, int b)
{
    int n = snprintf(dst, cap, "%s:%d-%d", path, a, b);
    if (n < 0 || (size_t)n >= cap) {
        if (cap) dst[0] = '\0';
        return 0;
    }
    return 1;
}

static void hv_fingerprint(struct zcl_harvest_card *c)
{
    char pre[512];
    unsigned char dig[32];
    int n = snprintf(pre, sizeof pre, "%s\n%s\n%s\nv1",
                     zcl_harvest_signal_name(c->signal), c->owned_path, c->symbol);
    if (n < 0 || (size_t)n >= sizeof pre) {
        c->fingerprint[0] = '\0';
        return;
    }
    zcl_sha3_256((const unsigned char *)pre, (size_t)n, dig);
    zcl_hex_encode(dig, 32, c->fingerprint);
    memcpy(c->card_id, "hv-", 3);
    memcpy(c->card_id + 3, c->fingerprint, 59);
    c->card_id[62] = '\0';
}

static int hv_better(const struct zcl_harvest_card *a, const struct zcl_harvest_card *b)
{
    if (a->priority != b->priority) return a->priority < b->priority;
    return strcmp(a->card_id, b->card_id) < 0;
}

static int hv_excluded(const struct zcl_hv_acc *a, const char *fp)
{
    size_t i;
    if (!a->opt->exclude_fingerprints) return 0;
    for (i = 0; i < a->opt->exclude_count; i++) {
        const char *e = a->opt->exclude_fingerprints[i];
        if (e && strcmp(e, fp) == 0) return 1;
    }
    return 0;
}

static size_t hv_repro_cap(size_t cap)
{
    if (cap < 8) return cap;
    return cap / 4;
}

static size_t hv_count_repro(const struct zcl_hv_acc *a, size_t *worst_repro)
{
    size_t i;
    size_t count = 0;
    size_t worst = 0;
    for (i = 0; i < a->n; i++) {
        if (a->cards[i].signal != ZCL_HARVEST_PACKAGE_REPRO) continue;
        if (count == 0 || hv_better(&a->cards[worst], &a->cards[i])) worst = i;
        count++;
    }
    if (worst_repro) *worst_repro = worst;
    return count;
}

static void hv_replace_worst(struct zcl_hv_acc *a, const struct zcl_harvest_card *c)
{
    size_t i;
    size_t worst = 0;
    size_t worst_repro = 0;
    size_t repro_cap = hv_repro_cap(a->cap);
    size_t repro_n;
    if (a->n == 0) return;
    repro_n = hv_count_repro(a, &worst_repro);
    if (c->signal == ZCL_HARVEST_PACKAGE_REPRO && repro_n >= repro_cap &&
        repro_n > 0) {
        if (hv_better(c, &a->cards[worst_repro])) a->cards[worst_repro] = *c;
        return;
    }
    if (c->signal != ZCL_HARVEST_PACKAGE_REPRO && repro_n > repro_cap) {
        a->cards[worst_repro] = *c;
        return;
    }
    for (i = 1; i < a->n; i++)
        if (hv_better(&a->cards[worst], &a->cards[i])) worst = i;
    if (hv_better(c, &a->cards[worst])) a->cards[worst] = *c;
}

static void hv_offer(struct zcl_hv_acc *a, const struct zcl_harvest_card *c)
{
    size_t i;
    for (i = 0; i < a->n; i++) {
        if (strcmp(a->cards[i].owned_path, c->owned_path) == 0) {
            if (hv_better(c, &a->cards[i])) a->cards[i] = *c;
            return;
        }
    }
    if (a->n < a->cap) {
        a->cards[a->n++] = *c;
        return;
    }
    hv_replace_worst(a, c);
}

static void hv_finish(struct zcl_hv_acc *a, struct zcl_harvest_card *c)
{
    hv_fingerprint(c);
    if (c->fingerprint[0] == '\0') return;
    if (hv_excluded(a, c->fingerprint)) return;
    hv_offer(a, c);
}

static void hv_stamp(struct zcl_harvest_card *c, enum zcl_harvest_signal_kind sig,
                     const char *path, const char *sym, const char *area,
                     const char *diff, int pri, int tokens, int metric, int off)
{
    memset(c, 0, sizeof *c);
    c->signal = sig;
    c->priority = pri;
    c->est_tokens = tokens;
    c->metric_value = metric;
    c->offload_ok = off ? true : false;
    hv_copy(c->area, sizeof c->area, area);
    hv_copy(c->difficulty, sizeof c->difficulty, diff);
    hv_copy(c->test_group, sizeof c->test_group, "contrib_harvest");
    hv_copy(c->owned_path, sizeof c->owned_path, path);
    hv_copy(c->symbol, sizeof c->symbol, sym);
}


void zcl_hv_emit_doc(struct zcl_hv_acc *a, const char *path, const char *sym,
                        const char *target, int line)
{
    struct zcl_harvest_card c;
    hv_stamp(&c, ZCL_HARVEST_DOC_CLAIM_DRIFT, path, sym, "docs-claims", "S",
             10, 400, line, 1);
    if (!hv_focus(c.focus_range, sizeof c.focus_range, path, line, line)) return;
    snprintf(c.summary, sizeof c.summary, "Doc claim %s target missing: %s",
             sym, target);
    hv_finish(a, &c);
}

void zcl_hv_emit_posix(struct zcl_hv_acc *a, const char *path, const char *sym,
                          int line)
{
    struct zcl_harvest_card c;
    hv_stamp(&c, ZCL_HARVEST_PORTABILITY_HYGIENE, path, sym, "win32-portability",
             "S", 15, 500, line, 1);
    if (!hv_focus(c.focus_range, sizeof c.focus_range, path, line, line)) return;
    snprintf(c.summary, sizeof c.summary, "Guard POSIX %s in %s", sym, path);
    hv_finish(a, &c);
}

void zcl_hv_emit_repro(struct zcl_hv_acc *a, const char *path, const char *pkg)
{
    struct zcl_harvest_card c;
    int n;
    hv_stamp(&c, ZCL_HARVEST_PACKAGE_REPRO, path, pkg, "commons-packages",
             "S", 20, 0, 0, 1);
    if (!hv_focus(c.focus_range, sizeof c.focus_range, path, 1, 1)) return;
    n = snprintf(c.summary, sizeof c.summary,
                 "Reproduce Commons package %s (Tier-0 CPU, 0 AI tokens)", pkg);
    if (n < 0 || (size_t)n >= sizeof c.summary) return;
    hv_finish(a, &c);
}

void zcl_hv_emit_complexity(struct zcl_hv_acc *a, const char *path,
                            const char *name, int m, int start, int end)
{
    struct zcl_harvest_card c;
    if (m < a->min_m || m > a->max_m) return;
    hv_stamp(&c, ZCL_HARVEST_COMPLEXITY_SPLIT, path, name, hv_area(path),
             hv_diff_m(m), 50 - m, m * 120, m, m <= 22);
    if (!hv_focus(c.focus_range, sizeof c.focus_range, path, start, end))
        return;
    snprintf(c.summary, sizeof c.summary, "Split %s (M=%d) in %s",
             c.symbol, m, c.owned_path);
    hv_finish(a, &c);
}

void zcl_hv_sort(struct zcl_harvest_card *c, size_t n)
{
    size_t i;
    for (i = 1; i < n; i++) {
        struct zcl_harvest_card key = c[i];
        size_t j = i;
        while (j > 0 && hv_better(&key, &c[j - 1])) {
            c[j] = c[j - 1];
            j--;
        }
        c[j] = key;
    }
}
