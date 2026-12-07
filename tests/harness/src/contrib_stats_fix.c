/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: Build in-memory contribution verdicts for the stats proof. */
#include "test/contrib_stats_fix.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
char csf_text[16384];
bool t_add(char *dst, size_t cap, const char *s)
{
    size_t n = strlen(dst), m = strlen(s);
    if (n + m + 1 > cap) return false;
    memcpy(dst + n, s, m + 1);
    return true;
}
void t_key(char *dst, char c, int upper)
{
    if (upper && c >= 'a' && c <= 'z') c = (char)(c - 'a' + 'A');
    memset(dst, c, 64);
    dst[64] = '\0';
}
void t_hex(char *dst, size_t n, unsigned base)
{
    size_t i;
    if (n > 0) memset(dst, '0', n);
    dst[n] = '\0';
    for (i = 0; i < 8 && i < n; i++) {
        unsigned v = (base >> ((7u - (unsigned)i) * 4u)) & 15u;
        dst[i] = (char)(v < 10u ? '0' + v : 'a' + (v - 10u));
    }
}
bool t_is_key(const char *s, char c)
{
    size_t i;
    for (i = 0; i < 64; i++) if (s[i] != c) return false;
    return s[64] == '\0';
}
struct t_ev t_ev(char keyc, const char *handle, const char *area,
                        unsigned sha, long long at, int attempt, long long turn)
{
    struct t_ev e;
    memset(&e, 0, sizeof e);
    e.keyc = keyc; e.handle = handle; e.card = "card-1"; e.area = area;
    e.status = "landed"; e.driver = NULL; e.sha = sha; e.at = at;
    e.attempt = attempt; e.turn = turn;
    return e;
}
bool t_cat(char *line, size_t cap, int *n, const char *fmt, long long v,
                  const char *text)
{
    int m = text ? snprintf(line + *n, cap - (size_t)*n, fmt, text)
                 : snprintf(line + *n, cap - (size_t)*n, fmt, v);
    if (m < 0 || (size_t)*n + (size_t)m >= cap) return false;
    *n += m;
    return true;
}
bool t_json(char *dst, size_t cap, const struct t_ev *e)
{
    char key[65], sha[41], line[1400];
    int n;
    t_key(key, e->keyc, e->upper_key);
    t_hex(sha, 40, e->sha);
    n = snprintf(line, sizeof line,
                 "{\"schema\":\"zcl.contrib_verdict.v1\",\"status\":\"%s\","
                 "\"contributor_key\":\"%s\",\"card_id\":\"%s\",\"area\":\"%s\","
                 "\"landed_commit\":\"%s\",\"landed_at\":%lld,\"attempt\":%d,"
                 "\"turnaround_s\":%lld,\"assertions_added\":%lld,"
                 "\"defects_resolved\":%lld,\"commons_repros\":%lld",
                 e->status, key, e->card, e->area, sha, e->at, e->attempt, e->turn,
                 e->assertions, e->defects, e->repros);
    if (n < 0 || (size_t)n >= sizeof line) return false;
    if (e->handle && !t_cat(line, sizeof line, &n, ",\"handle\":\"%s\"", 0, e->handle))
        return false;
    if (e->driver && !t_cat(line, sizeof line, &n, ",\"driver\":\"%s\"", 0, e->driver))
        return false;
    if (e->warn_on && !t_cat(line, sizeof line, &n, ",\"warnings_delta\":%lld",
                             e->warnings, NULL))
        return false;
    if ((size_t)n + 3 >= sizeof line) return false;
    line[n++] = '}';
    line[n++] = '\n';
    line[n] = '\0';
    return t_add(dst, cap, line);
}
bool t_git(char *dst, size_t cap, const struct t_ev *e, int note)
{
    char key[65], sha[41], line[1400];
    int n;
    t_key(key, e->keyc, 0);
    t_hex(sha, 40, e->sha);
    n = snprintf(line, sizeof line,
                 "COMMIT %s\nTIME %lld\nZ23-Contrib-Key: %s\n%s%s%s"
                 "Z23-Card: %s\nZ23-Area: %s\nZ23-Attempt: %d\n"
                 "Z23-Turnaround-S: %lld\nZ23-Assertions: %lld\n"
                 "Z23-Defects: %lld\nZ23-Repros: %lld\n%s---\n",
                 sha, e->at, key, e->handle ? "Z23-Handle: " : "",
                 e->handle ? e->handle : "", e->handle ? "\n" : "", e->card, e->area,
                 e->attempt, e->turn, e->assertions, e->defects, e->repros,
                 note ? "Z23-Note: kept\n" : "");
    if (n < 0 || (size_t)n >= sizeof line) return false;
    return t_add(dst, cap, line);
}
struct zcl_contrib_stats_ledger *t_ledger(void)
{
    return calloc(1, sizeof(struct zcl_contrib_stats_ledger));
}
const struct zcl_contrib_stats_row *t_row(
    const struct zcl_contrib_stats_ledger *ledger, char keyc)
{
    int i;
    for (i = 0; i < ledger->row_count; i++)
        if (ledger->rows[i].contributor_key[0] == keyc) return &ledger->rows[i];
    return NULL;
}
bool t_eq_id(const struct zcl_contrib_stats_row *a,
                    const struct zcl_contrib_stats_row *b)
{
    return !strcmp(a->contributor_key, b->contributor_key) &&
           !strcmp(a->display_name, b->display_name) &&
           a->landed_slices == b->landed_slices && a->first_try_lands == b->first_try_lands &&
           a->first_try_pct == b->first_try_pct && a->tier == b->tier &&
           a->distinct_areas == b->distinct_areas;
}
bool t_eq_num(const struct zcl_contrib_stats_row *a,
                     const struct zcl_contrib_stats_row *b)
{
    return a->assertions_added == b->assertions_added &&
           a->defects_resolved == b->defects_resolved &&
           a->commons_repros == b->commons_repros && a->warnings_delta == b->warnings_delta &&
           a->median_turnaround_s == b->median_turnaround_s &&
           a->active_weeks == b->active_weeks && a->last_landed_at == b->last_landed_at &&
           a->area_mask == b->area_mask;
}
bool t_many(struct zcl_contrib_stats_ledger *ledger, char keyc, int n,
                   int firsts, int areas, unsigned sha0)
{
    int i;
    csf_text[0] = '\0';
    for (i = 0; i < n; i++) {
        const char *area = (areas == 2 && (i % 2)) ? "cli-ux" : "crypto-tests";
        struct t_ev e = t_ev(keyc, "h", area, sha0 + (unsigned)i, 1700000000LL + i,
                             i < firsts ? 1 : 2, 10);
        if (!t_json(csf_text, sizeof csf_text, &e)) return false;
    }
    return zcl_contrib_stats_ingest_jsonl(ledger, csf_text, strlen(csf_text));
}
bool t_one(char keyc, const char *handle, unsigned sha, long long turn,
                  int attempt, long long assertions)
{
    struct t_ev e = t_ev(keyc, handle, "crypto-tests", sha, 1700000000LL, attempt, turn);
    e.assertions = assertions;
    return t_json(csf_text, sizeof csf_text, &e);
}
bool t_ada(const struct zcl_contrib_stats_row *a)
{
    return a && t_is_key(a->contributor_key, 'a') && !strcmp(a->display_name, "ada@aaaaaaaa") &&
           a->landed_slices == 2 && a->first_try_pct == 100 && a->assertions_added == 5 &&
           a->defects_resolved == 1 && a->commons_repros == 1 && a->warnings_delta == 3 &&
           a->median_turnaround_s == 70 && a->active_weeks == 2 && a->tier == 0;
}
