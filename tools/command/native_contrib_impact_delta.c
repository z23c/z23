/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: reproducible impact accounting and the C23 churn gate.
 * Pure C23, no heap, no VLAs. Physical totals follow the author.
 * Point shares follow the role and are not redistributed. */
#include "command/native_contrib_impact_delta.h"
#include "base/hex.h"
#include "sha3/sha3.h"
#include <stdint.h>
#include <string.h>
struct cid_lex {
    const char *s;
    size_t n;
    size_t i;
    struct sha3_256_ctx ctx;
    int emitted;
    int gap;
    int pp;
    int exp;
};
static int cid_ws(unsigned char c) {
    return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\v' || c == '\f'; }
static int cid_digit(unsigned char c) {
    return c >= '0' && c <= '9'; }
static void cid_emit(struct cid_lex *lx, unsigned char c) {
    unsigned char sp = ' ';
    if (lx->gap && lx->emitted) sha3_256_write(&lx->ctx, &sp, 1);
    lx->gap = 0;
    lx->emitted = 1;
    sha3_256_write(&lx->ctx, &c, 1); }
static void cid_gap(struct cid_lex *lx) {
    if (lx->emitted) lx->gap = 1;
    lx->pp = 0;
    lx->exp = 0; }
static int cid_line_comment(struct cid_lex *lx) {
    lx->i += 2;
    while (lx->i < lx->n && lx->s[lx->i] != '\n') lx->i++;
    cid_gap(lx);
    return 1; }
static void cid_raw(struct cid_lex *lx, unsigned char c);
static int cid_block_comment(struct cid_lex *lx) {
    lx->i += 2;
    while (lx->i + 1 < lx->n) {
        if (lx->s[lx->i] == '*' && lx->s[lx->i + 1] == '/') {
            lx->i += 2;
            cid_gap(lx);
            return 1; }
        lx->i++; }
    return 0; }
static int cid_slash(struct cid_lex *lx) {
    unsigned char n = 0;
    if (lx->i + 1 < lx->n) n = (unsigned char)lx->s[lx->i + 1];
    if (n == '/') return cid_line_comment(lx);
    if (n == '*') return cid_block_comment(lx);
    lx->i++;
    cid_raw(lx, '/');
    return 1; }
static int cid_span(struct cid_lex *lx, unsigned char q) {
    unsigned char c = 0;
    if (lx->i >= lx->n || (unsigned char)lx->s[lx->i] != q) return 0;
    cid_emit(lx, q);
    lx->i++;
    while (lx->i < lx->n) {
        c = (unsigned char)lx->s[lx->i++];
        cid_emit(lx, c);
        if (c == '\\') {
            if (lx->i >= lx->n) return 0;
            c = (unsigned char)lx->s[lx->i++];
            cid_emit(lx, c);
            continue; }
        if (c == q) return 1; }
    return 0; }
static int cid_pp_cont(unsigned char c, int exp) {
    if (cid_digit(c)) return 1;
    if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')) return 1;
    if (c == '_' || c == '.') return 1;
    if (exp && (c == '+' || c == '-')) return 1;
    return 0; }
static void cid_pp_start(struct cid_lex *lx, unsigned char c) {
    unsigned char nxt = 0;
    lx->exp = 0;
    if (cid_digit(c)) {
        lx->pp = 1;
        return; }
    if (c == '.' && lx->i < lx->n) nxt = (unsigned char)lx->s[lx->i];
    lx->pp = cid_digit(nxt); }
static void cid_raw(struct cid_lex *lx, unsigned char c) {
    int cont = lx->emitted && !lx->gap;
    cid_emit(lx, c);
    if (!cont) {
        cid_pp_start(lx, c);
        return; }
    if (!lx->pp || !cid_pp_cont(c, lx->exp)) {
        lx->pp = 0;
        lx->exp = 0;
        return; }
    lx->exp = (c == 'e' || c == 'E' || c == 'p' || c == 'P'); }
static int cid_quoted(struct cid_lex *lx, unsigned char q) {
    int ok = cid_span(lx, q);
    lx->pp = 0;
    lx->exp = 0;
    return ok; }
static int cid_tick(struct cid_lex *lx) {
    unsigned char n = 0;
    int sep = 0;
    if (lx->pp && !lx->gap && lx->i + 1 < lx->n) {
        n = (unsigned char)lx->s[lx->i + 1];
        sep = cid_digit(n); }
    if (sep) {
        lx->i += 2;
        cid_emit(lx, '\'');
        cid_raw(lx, n);
        return 1; }
    return cid_quoted(lx, '\''); }
static int cid_one(struct cid_lex *lx) {
    unsigned char c = (unsigned char)lx->s[lx->i];
    if (cid_ws(c)) {
        lx->i++;
        cid_gap(lx);
        return 1; }
    if (c == '/') return cid_slash(lx);
    if (c == '"') return cid_quoted(lx, '"');
    if (c == '\'') return cid_tick(lx);
    lx->i++;
    cid_raw(lx, c);
    return 1; }
bool zcl_c23_lex_fingerprint_sha3(const char *src, size_t len, char out_hex[65]) {
    struct cid_lex lx;
    uint8_t dig[32];
    if (!out_hex) return false;
    out_hex[0] = '\0';
    if (!src && len) return false;
    memset(&lx, 0, sizeof lx);
    sha3_256_init(&lx.ctx);
    lx.s = src ? src : "";
    lx.n = len;
    while (lx.i < lx.n) {
        if (!cid_one(&lx)) return false; }
    sha3_256_finalize(&lx.ctx, dig);
    zcl_hex_encode(dig, 32, out_hex);
    return true; }
uint32_t zcl_contrib_effective_tokens(uint32_t reported_tokens, uint32_t brief_bytes, uint32_t diff_bytes,
                                     uint8_t attempt_number) {
    uint64_t att = attempt_number ? (uint64_t)attempt_number : 1ull;
    uint64_t floor = (uint64_t)brief_bytes / 3ull;
    floor += 2ull * (uint64_t)diff_bytes;
    floor += 1500ull * att;
    if (floor > UINT32_MAX) floor = UINT32_MAX;
    if ((uint64_t)reported_tokens > floor) return reported_tokens;
    return (uint32_t)floor; }
static int cid_range_ok(int start, int end) {
    return start >= 1 && end >= 1 && start <= end; }
bool zcl_contrib_review_defect_confirmed(int cited_start, int cited_end, int edit_start, int edit_end) {
    int64_t lo;
    int64_t hi;
    if (!cid_range_ok(cited_start, cited_end) || !cid_range_ok(edit_start, edit_end)) return false;
    lo = (int64_t)cited_start - 8;
    if (lo < 1) lo = 1;
    hi = (int64_t)cited_end + 8;
    return (int64_t)edit_start <= hi && lo <= (int64_t)edit_end; }
static int cid_mission_ch(char c) {
    if (c >= 'a' && c <= 'z') return 1;
    if (c >= 'A' && c <= 'Z') return 1;
    if (c >= '0' && c <= '9') return 1;
    return c == '-' || c == '_' || c == '.'; }
static int cid_mission_ok(const char *m) {
    size_t i = 0;
    if (!m || !m[0]) return 0;
    while (i < 31 && m[i]) {
        if (!cid_mission_ch(m[i])) return 0;
        i++; }
    return m[i] == '\0'; }
static int cid_id_ok(const char *s, size_t cap, size_t nbytes, int empty_ok) {
    size_t n = 0;
    uint8_t buf[32];
    if (!s || nbytes == 0 || nbytes > sizeof buf) return 0;
    if (cap < nbytes * 2u + 1u) return 0;
    while (n < cap && s[n] != '\0') n++;
    if (n >= cap) return 0;
    if (n == 0) return empty_ok;
    if (n != nbytes * 2u) return 0;
    return zcl_hex_decode_lower(s, buf, nbytes) ? 1 : 0; }
static int cid_clash_ok(const struct zcl_contrib_impact_delta_v1 *d) {
    if (d->reviewer_pubkey[0] && strcmp(d->reviewer_pubkey, d->author_pubkey) == 0) return 0;
    if (d->verifier_pubkeys[0][0] && strcmp(d->verifier_pubkeys[0], d->author_pubkey) == 0) return 0;
    if (d->verifier_pubkeys[1][0] && strcmp(d->verifier_pubkeys[1], d->author_pubkey) == 0) return 0;
    if (d->verifier_pubkeys[0][0] && d->verifier_pubkeys[1][0]
        && strcmp(d->verifier_pubkeys[0], d->verifier_pubkeys[1]) == 0)
        return 0;
    return 1; }
static int cid_flags_ok(const struct zcl_contrib_impact_delta_v1 *d) {
    return d->c_lex_changed < 2 && d->is_doc_card < 2 && d->review_defect_confirmed < 2; }
static int cid_usable(const struct zcl_contrib_impact_delta_v1 *d) {
    if (!d || d->landed_at_unix <= 0 || !cid_flags_ok(d)) return 0;
    if (!cid_mission_ok(d->mission_id)) return 0;
    if (!cid_id_ok(d->verdict_id, sizeof d->verdict_id, 32, 0)) return 0;
    if (!cid_id_ok(d->landed_commit_oid, sizeof d->landed_commit_oid, 20, 0)) return 0;
    if (!cid_id_ok(d->author_pubkey, sizeof d->author_pubkey, 32, 0)) return 0;
    if (!cid_id_ok(d->proposer_pubkey, sizeof d->proposer_pubkey, 32, 1)) return 0;
    if (!cid_id_ok(d->reviewer_pubkey, sizeof d->reviewer_pubkey, 32, 1)) return 0;
    if (!cid_id_ok(d->verifier_pubkeys[0], sizeof d->verifier_pubkeys[0], 32, 1)) return 0;
    if (!cid_id_ok(d->verifier_pubkeys[1], sizeof d->verifier_pubkeys[1], 32, 1)) return 0;
    return cid_clash_ok(d); }
bool zcl_contrib_delta_finalize(struct zcl_contrib_impact_delta_v1 *d) {
    uint32_t tokens;
    uint32_t weighted;
    if (!cid_usable(d)) return false;
    tokens = zcl_contrib_effective_tokens(d->reported_tokens, d->brief_bytes, d->diff_bytes, d->attempt_number);
    if (!d->is_doc_card && !d->c_lex_changed) weighted = 0;
    else weighted = d->base_impact_pts;
    d->effective_tokens = tokens;
    d->weighted_impact_pts = weighted;
    return true; }
static int cid_key_eq(const char *field, const char *target) {
    return field[0] != '\0' && strcmp(field, target) == 0; }
static uint32_t cid_pct(uint32_t pts, uint32_t pct) {
    return (uint32_t)(((uint64_t)pts * (uint64_t)pct) / 100ull); }
static uint32_t cid_verifier_pts(const struct zcl_contrib_impact_delta_v1 *d, const char *key) {
    uint32_t n = 0;
    int hit = 0;
    uint32_t pool;
    if (d->verifier_pubkeys[0][0] != '\0') {
        n++;
        if (cid_key_eq(d->verifier_pubkeys[0], key)) hit = 1; }
    if (d->verifier_pubkeys[1][0] != '\0') {
        n++;
        if (cid_key_eq(d->verifier_pubkeys[1], key)) hit = 1; }
    if (!hit || n == 0) return 0;
    pool = cid_pct(d->weighted_impact_pts, 10u);
    return pool / n; }
/* 60 author + 20 proposer + 10 reviewer + 10 verifier pool.
 * The same key collects every share it holds. Empty roles drop out. */
static uint32_t cid_role_pts(const struct zcl_contrib_impact_delta_v1 *d, const char *key) {
    uint32_t got = 0;
    if (cid_key_eq(d->author_pubkey, key)) got += cid_pct(d->weighted_impact_pts, 60u);
    if (cid_key_eq(d->proposer_pubkey, key)) got += cid_pct(d->weighted_impact_pts, 20u);
    if (cid_key_eq(d->reviewer_pubkey, key)) got += cid_pct(d->weighted_impact_pts, 10u);
    got += cid_verifier_pts(d, key);
    return got; }
static int cid_i64_add(int64_t *dst, int64_t add) {
    if (add > 0 && *dst > INT64_MAX - add) return 0;
    if (add < 0 && *dst < INT64_MIN - add) return 0;
    *dst += add;
    return 1; }
static int cid_phys_add(struct zcl_contrib_profile_v3 *o, const struct zcl_contrib_impact_delta_v1 *d) {
    uint64_t s;
    if (o->landed_slices == UINT32_MAX) return 0;
    o->landed_slices++;
    if (d->attempt_number == 1 && o->first_try_slices < UINT32_MAX) o->first_try_slices++;
    s = (uint64_t)o->win32_cards_cleared + d->win32_cards_cleared;
    o->win32_cards_cleared = s > UINT32_MAX ? UINT32_MAX : (uint32_t)s;
    if (!cid_i64_add(&o->assertions_added, d->assertions_added)) return 0;
    s = (uint64_t)o->warnings_eliminated + d->warnings_eliminated;
    o->warnings_eliminated = s > UINT32_MAX ? UINT32_MAX : (uint32_t)s;
    if (!cid_i64_add(&o->binary_bytes_delta, d->binary_bytes_delta)) return 0;
    if (!cid_i64_add(&o->sync_ms_delta, d->sync_ms_delta)) return 0;
    if (o->ci_seconds_saved_est > UINT64_MAX - d->ci_seconds_saved_est) return 0;
    o->ci_seconds_saved_est += d->ci_seconds_saved_est;
    if (o->total_effective_tokens > UINT64_MAX - d->effective_tokens) return 0;
    o->total_effective_tokens += d->effective_tokens;
    return 1; }
static int cid_replay(const struct zcl_contrib_impact_delta_v1 *ds, size_t i) {
    size_t j;
    for (j = 0; j < i; j++) {
        if (!cid_usable(&ds[j])) continue;
        if (strcmp(ds[j].verdict_id, ds[i].verdict_id) == 0) return 1; }
    return 0; }
static int cid_touches(const struct zcl_contrib_impact_delta_v1 *d, const char *key) {
    if (cid_key_eq(d->author_pubkey, key)) return 1;
    if (cid_key_eq(d->proposer_pubkey, key)) return 1;
    if (cid_key_eq(d->reviewer_pubkey, key)) return 1;
    if (cid_key_eq(d->verifier_pubkeys[0], key)) return 1;
    if (cid_key_eq(d->verifier_pubkeys[1], key)) return 1;
    return 0; }
/* before < 0 selects the latest active UTC day. Otherwise the latest
 * active day strictly older than before. */
static int64_t cid_active_day(const struct zcl_contrib_impact_delta_v1 *ds,
                             size_t n, const char *key, int64_t before) {
    size_t i;
    int64_t best = -1;
    for (i = 0; i < n; i++) {
        int64_t day;
        if (!cid_usable(&ds[i]) || cid_replay(ds, i)) continue;
        if (!cid_touches(&ds[i], key)) continue;
        day = ds[i].landed_at_unix / 86400;
        if (before >= 0 && day >= before) continue;
        if (day > best) best = day; }
    return best; }
static uint32_t cid_streak(const struct zcl_contrib_impact_delta_v1 *ds,
                          size_t n, const char *key, int64_t now_unix) {
    int64_t now_day = now_unix / 86400;
    int64_t cursor = cid_active_day(ds, n, key, -1);
    uint32_t got = 0;
    if (cursor < 0) return 0;
    if (cursor + 1 < now_day) return 0;
    while (got < UINT32_MAX) {
        int64_t prev = cid_active_day(ds, n, key, cursor);
        got++;
        if (prev < 0 || prev + 1 != cursor) return got;
        cursor = prev; }
    return got; }
static int cid_mission_index(const char *const *ids, size_t n, const char *id) {
    size_t i;
    for (i = 0; i < n; i++) {
        if (ids[i] && strcmp(ids[i], id) == 0) return (int)i; }
    return -1; }
static int cid_mission_init(struct zcl_contrib_profile_v3 *o, const char *const *ids, const uint32_t *tots,
                           size_t n) {
    size_t i;
    if (n > 8) return 0;
    o->mission_count = n;
    for (i = 0; i < n; i++) {
        size_t k = 0;
        if (!ids[i] || !cid_mission_ok(ids[i])) return 0;
        memset(o->missions[i].mission_id, 0, 32);
        while (k < 31 && ids[i][k]) {
            o->missions[i].mission_id[k] = ids[i][k];
            k++; }
        o->missions[i].mission_total_cards = tots[i];
        o->missions[i].cleared_by_volunteer = 0;
        o->missions[i].mission_pct_bps = 0; }
    return 1; }
static void cid_role_counts(struct zcl_contrib_profile_v3 *o, const struct zcl_contrib_impact_delta_v1 *d,
                           const char *key) {
    if (cid_key_eq(d->proposer_pubkey, key) && o->proposals_landed < UINT32_MAX) o->proposals_landed++;
    if (cid_key_eq(d->reviewer_pubkey, key)) {
        if (o->reviews_landed < UINT32_MAX) o->reviews_landed++;
        if (d->review_defect_confirmed && o->defects_caught_in_review < UINT32_MAX)
            o->defects_caught_in_review++; }
    if ((cid_key_eq(d->verifier_pubkeys[0], key) || cid_key_eq(d->verifier_pubkeys[1], key))
        && o->patches_verified_cpu < UINT32_MAX)
        o->patches_verified_cpu++; }
static int cid_points_add(struct zcl_contrib_profile_v3 *o, const struct zcl_contrib_impact_delta_v1 *d,
                         const char *key) {
    uint32_t pts = cid_role_pts(d, key);
    if (o->total_weighted_impact_pts > UINT64_MAX - pts) return 0;
    o->total_weighted_impact_pts += pts;
    return 1; }
static int cid_apply(struct zcl_contrib_profile_v3 *o, const struct zcl_contrib_impact_delta_v1 *ds, size_t i,
                    const char *key, const char *const *ids, size_t nids) {
    const struct zcl_contrib_impact_delta_v1 *d = &ds[i];
    int mi = -1;
    if (!cid_usable(d) || cid_replay(ds, i)) return 1;
    if (cid_key_eq(d->author_pubkey, key)) {
        if (!cid_phys_add(o, d)) return 0;
        mi = cid_mission_index(ids, nids, d->mission_id);
        if (mi >= 0 && o->missions[mi].cleared_by_volunteer < UINT32_MAX)
            o->missions[mi].cleared_by_volunteer++; }
    if (!cid_points_add(o, d, key)) return 0;
    cid_role_counts(o, d, key);
    return 1; }
static void cid_mission_bps(struct zcl_contrib_profile_v3 *o) {
    size_t i;
    for (i = 0; i < o->mission_count; i++) {
        uint32_t tot = o->missions[i].mission_total_cards;
        uint32_t den = tot ? tot : 1u;
        uint64_t q = ((uint64_t)o->missions[i].cleared_by_volunteer * 10000ull) / den;
        if (q > 10000ull) q = 10000ull;
        o->missions[i].mission_pct_bps = (uint32_t)q; } }
static void cid_rates(struct zcl_contrib_profile_v3 *o, const struct zcl_contrib_impact_delta_v1 *ds, size_t n,
                     const char *key, int64_t now_unix) {
    uint32_t landed = o->landed_slices ? o->landed_slices : 1u;
    uint64_t den;
    uint64_t q = ((uint64_t)o->first_try_slices * 10000ull) / landed;
    if (q > 10000ull) q = 10000ull;
    o->first_try_land_bps = (uint32_t)q;
    den = o->total_effective_tokens;
    if (den < 10000ull) den = 10000ull;
    q = (o->total_weighted_impact_pts * 10000ull) / den;
    o->impact_per_10k_tokens = q > UINT32_MAX ? UINT32_MAX : (uint32_t)q;
    o->active_streak_days = cid_streak(ds, n, key, now_unix); }
static int cid_args_ok(const struct zcl_contrib_impact_delta_v1 *deltas, size_t count, const char *target,
                      const char *const *mission_ids,
                      const uint32_t *mission_totals,
                      size_t mission_catalog_count, int64_t now_unix) {
    if (!target || !cid_id_ok(target, 65, 32, 0)) return 0;
    if (count > 0 && !deltas) return 0;
    if (now_unix <= 0) return 0;
    if (mission_catalog_count > 8) return 0;
    if (mission_catalog_count > 0 && (!mission_ids || !mission_totals)) return 0;
    return 1; }
bool zcl_contrib_profile_v3_reduce(const struct zcl_contrib_impact_delta_v1 *deltas, size_t count,
    const char *target_pubkey, const char *const *mission_ids,
    const uint32_t *mission_totals, size_t mission_catalog_count,
    int64_t now_unix, struct zcl_contrib_profile_v3 *out) {
    size_t i;
    if (!out) return false;
    memset(out, 0, sizeof *out);
    if (!cid_args_ok(deltas, count, target_pubkey, mission_ids, mission_totals,
                     mission_catalog_count, now_unix))
        return false;
    memcpy(out->pubkey, target_pubkey, 64);
    out->pubkey[64] = '\0';
    if (!cid_mission_init(out, mission_ids, mission_totals, mission_catalog_count)) return false;
    for (i = 0; i < count; i++) {
        if (!cid_apply(out, deltas, i, target_pubkey, mission_ids, mission_catalog_count)) return false; }
    cid_rates(out, deltas, count, target_pubkey, now_unix);
    cid_mission_bps(out);
    return true; }
