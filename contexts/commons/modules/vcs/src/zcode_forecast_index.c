/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: Rebuildable read-only CAS projection walker for zcl.forecast.v1 and
 * zcl.forecast.provenance.v1, plus read-only JSONL outcome/history feed loader. */
#include "vcs/zcode_forecast_market.h"

#include "base/bytes.h"
#include "base/hex.h"
#include "base/safe_alloc.h"
#include "crypto/sha3.h"
#include "json/json.h"
#include "util/path_util.h"
#include "vcs/vcs_object.h"

#include <dirent.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const struct vcs_object_wire_rule forecast_index_rules[] = {
    { VCS_ZCODE_FORECAST_WIRE_BYTES, VCS_ZCODE_FORECAST_WIRE_BYTES,
      {'Z', 'C', 'F', 'R', 'C', 'S', '1', '\n'}, 8 },
    { VCS_ZCODE_FORECAST_PROVENANCE_WIRE_BYTES,
      VCS_ZCODE_FORECAST_PROVENANCE_WIRE_BYTES,
      {'Z', 'C', 'F', 'P', 'R', 'V', '1', '\n'}, 8 },
};

struct vcs_zcode_forecast_index {
    struct vcs_zcode_forecast_index_forecast_entry *forecasts;
    size_t forecast_count;
    struct vcs_zcode_forecast_index_provenance_entry *provenances;
    size_t provenance_count;
    size_t skipped_invalid;
    bool capped;
};

static int fi_cmp_forecast(const void *a, const void *b)
{
    const struct vcs_zcode_forecast_index_forecast_entry *fa =
        (const struct vcs_zcode_forecast_index_forecast_entry *)a;
    const struct vcs_zcode_forecast_index_forecast_entry *fb =
        (const struct vcs_zcode_forecast_index_forecast_entry *)b;
    if (fa->forecast.created_unix != fb->forecast.created_unix)
        return fa->forecast.created_unix < fb->forecast.created_unix ? -1 : 1;
    return memcmp(fa->forecast_root, fb->forecast_root, 32);
}

static int fi_cmp_prov(const void *a, const void *b)
{
    const struct vcs_zcode_forecast_index_provenance_entry *pa =
        (const struct vcs_zcode_forecast_index_provenance_entry *)a;
    const struct vcs_zcode_forecast_index_provenance_entry *pb =
        (const struct vcs_zcode_forecast_index_provenance_entry *)b;
    int c = memcmp(pa->provenance.forecast_root,
                   pb->provenance.forecast_root, 32);
    return c != 0 ? c : memcmp(pa->provenance_root, pb->provenance_root, 32);
}

static void fi_store_matched(struct vcs_zcode_forecast_index *idx,
                             size_t matched, const uint8_t *wire, size_t len,
                             const uint8_t addr[32])
{
    uint8_t root[32];
    if (matched == 0) {
        struct vcs_zcode_forecast_v1 f;
        if (vcs_zcode_forecast_parse(wire, len, &f) != VCS_ZCODE_FORECAST_OK ||
            vcs_zcode_forecast_root(&f, root) != VCS_ZCODE_FORECAST_OK ||
            memcmp(root, addr, 32) != 0) {
            idx->skipped_invalid++;
            return;
        }
        if (idx->forecast_count >= VCS_ZCODE_FORECAST_INDEX_MAX_FORECASTS) {
            idx->capped = true;
            return;
        }
        struct vcs_zcode_forecast_index_forecast_entry *e =
            &idx->forecasts[idx->forecast_count++];
        memcpy(e->forecast_root, addr, 32);
        e->forecast = f;
        return;
    }
    struct vcs_zcode_forecast_provenance_v1 p;
    if (vcs_zcode_forecast_provenance_parse(wire, len, &p) !=
            VCS_ZCODE_FORECAST_OK ||
        vcs_zcode_forecast_provenance_root(&p, root) !=
            VCS_ZCODE_FORECAST_OK ||
        memcmp(root, addr, 32) != 0) {
        idx->skipped_invalid++;
        return;
    }
    if (idx->provenance_count >= VCS_ZCODE_FORECAST_INDEX_MAX_PROVENANCES) {
        idx->capped = true;
        return;
    }
    struct vcs_zcode_forecast_index_provenance_entry *pe =
        &idx->provenances[idx->provenance_count++];
    memcpy(pe->provenance_root, addr, 32);
    pe->provenance = p;
}

static void fi_consider_object(const char *workspace, const char *hex64,
                               struct vcs_zcode_forecast_index *idx)
{
    uint8_t addr[32];
    if (!zcl_hex_decode_lower(hex64, addr, 32)) return;
    uint8_t *wire = NULL;
    size_t len = 0, matched = 0;
    int rc = vcs_object_load_raw_matching(
        workspace, addr, forecast_index_rules, 2u, &wire, &len, &matched);
    if (rc == 1) return;
    if (rc != 0) {
        idx->skipped_invalid++;
        return;
    }
    fi_store_matched(idx, matched, wire, len, addr);
    free(wire);
}

static void fi_scan_shard(const char *workspace, const char *shard_path,
                          const char *shard,
                          struct vcs_zcode_forecast_index *idx)
{
    DIR *d = opendir(shard_path);
    if (!d) return;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (!zcl_is_lower_hex(de->d_name, 62)) continue;
        char hex64[65];
        int n = snprintf(hex64, sizeof(hex64), "%s%s", shard, de->d_name);
        if (n == 64) fi_consider_object(workspace, hex64, idx);
    }
    closedir(d);
}

struct vcs_zcode_forecast_index *vcs_zcode_forecast_index_build(
    const char *workspace)
{
    if (!workspace || !workspace[0]) return NULL;
    struct vcs_zcode_forecast_index *idx =
        zcl_calloc(1, sizeof(*idx), "forecast_index");
    if (!idx) return NULL;
    idx->forecasts = zcl_calloc(VCS_ZCODE_FORECAST_INDEX_MAX_FORECASTS,
                                sizeof(*idx->forecasts), "forecast_idx_rows");
    idx->provenances = zcl_calloc(VCS_ZCODE_FORECAST_INDEX_MAX_PROVENANCES,
                                  sizeof(*idx->provenances),
                                  "forecast_idx_provs");
    if (!idx->forecasts || !idx->provenances) {
        vcs_zcode_forecast_index_free(idx);
        return NULL;
    }

    char objects[4400];
    int n = snprintf(objects, sizeof(objects), "%s/.zvcs/objects", workspace);
    if (n <= 0 || (size_t)n >= sizeof(objects)) {
        vcs_zcode_forecast_index_free(idx);
        return NULL;
    }
    DIR *d = opendir(objects);
    if (!d) return idx;

    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (!zcl_is_lower_hex(de->d_name, 2)) continue;
        char shard_path[4400];
        int sn = snprintf(shard_path, sizeof(shard_path), "%s/%s",
                          objects, de->d_name);
        if (sn > 0 && (size_t)sn < sizeof(shard_path))
            fi_scan_shard(workspace, shard_path, de->d_name, idx);
    }
    closedir(d);

    if (idx->forecast_count > 1u)
        qsort(idx->forecasts, idx->forecast_count,
              sizeof(*idx->forecasts), fi_cmp_forecast);
    if (idx->provenance_count > 1u)
        qsort(idx->provenances, idx->provenance_count,
              sizeof(*idx->provenances), fi_cmp_prov);
    return idx;
}

void vcs_zcode_forecast_index_free(struct vcs_zcode_forecast_index *index)
{
    if (!index) return;
    free(index->forecasts);
    free(index->provenances);
    free(index);
}

size_t vcs_zcode_forecast_index_forecast_count(
    const struct vcs_zcode_forecast_index *index)
{
    return index ? index->forecast_count : 0u;
}

const struct vcs_zcode_forecast_index_forecast_entry *
vcs_zcode_forecast_index_forecast_at(
    const struct vcs_zcode_forecast_index *index, size_t i)
{
    if (!index || i >= index->forecast_count) return NULL;
    return &index->forecasts[i];
}

size_t vcs_zcode_forecast_index_provenance_count(
    const struct vcs_zcode_forecast_index *index)
{
    return index ? index->provenance_count : 0u;
}

const struct vcs_zcode_forecast_index_provenance_entry *
vcs_zcode_forecast_index_provenance_at(
    const struct vcs_zcode_forecast_index *index, size_t i)
{
    if (!index || i >= index->provenance_count) return NULL;
    return &index->provenances[i];
}

const struct vcs_zcode_forecast_index_provenance_entry *
vcs_zcode_forecast_index_find_provenance(
    const struct vcs_zcode_forecast_index *index,
    const uint8_t forecast_root[32])
{
    if (!index || !forecast_root || index->provenance_count == 0) return NULL;
    size_t lo = 0, hi = index->provenance_count;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2u;
        int c = memcmp(index->provenances[mid].provenance.forecast_root,
                       forecast_root, 32);
        if (c < 0) lo = mid + 1u;
        else hi = mid;
    }
    if (lo < index->provenance_count &&
        memcmp(index->provenances[lo].provenance.forecast_root,
               forecast_root, 32) == 0)
        return &index->provenances[lo];
    return NULL;
}

size_t vcs_zcode_forecast_index_skipped_invalid(
    const struct vcs_zcode_forecast_index *index)
{
    return index ? index->skipped_invalid : 0u;
}

bool vcs_zcode_forecast_index_capped(
    const struct vcs_zcode_forecast_index *index)
{
    return index ? index->capped : false;
}

/* ── Read-only JSONL outcome & historical baseline feed loader ────────── */

#define FI_FEED_MAX_LINES 4096u
#define FI_FEED_MAX_LINE_BYTES 8192u

static bool fi_json_hex32_opt(const struct json_value *obj, const char *key,
                              uint8_t out[32], bool clear_on_miss)
{
    if (clear_on_miss) memset(out, 0, 32);
    const struct json_value *v = obj ? json_get(obj, key) : NULL;
    if (!v || v->type != JSON_STR) return false;
    const char *s = json_get_str(v);
    return s && strlen(s) == 64u && zcl_hex_decode_lower(s, out, 32);
}

static bool fi_parse_i64_field(const struct json_value *obj, const char *key,
                               int64_t fallback, int64_t *out)
{
    const struct json_value *v = obj ? json_get(obj, key) : NULL;
    if (!v || v->type != JSON_INT) {
        *out = fallback;
        return false;
    }
    *out = json_get_int(v);
    return true;
}

static bool fi_nonempty_str(const struct json_value *obj, const char *key,
                            const char **out)
{
    const struct json_value *v = obj ? json_get(obj, key) : NULL;
    const char *s = (v && v->type == JSON_STR) ? json_get_str(v) : NULL;
    if (!s || !s[0]) {
        *out = NULL;
        return false;
    }
    *out = s;
    return true;
}

static uint8_t fi_parse_outcome_val(const struct json_value *v)
{
    if (!v) return VCS_ZCODE_FORECAST_OUTCOME_UNRESOLVED;
    if (v->type == JSON_BOOL)
        return json_get_bool(v) ? VCS_ZCODE_FORECAST_OUTCOME_TRUE
                                : VCS_ZCODE_FORECAST_OUTCOME_FALSE;
    if (v->type == JSON_STR) {
        const char *s = json_get_str(v);
        if (s && strcmp(s, "true") == 0) return VCS_ZCODE_FORECAST_OUTCOME_TRUE;
        if (s && strcmp(s, "false") == 0) return VCS_ZCODE_FORECAST_OUTCOME_FALSE;
    }
    return VCS_ZCODE_FORECAST_OUTCOME_UNRESOLVED;
}

static bool fi_push_history(struct vcs_zcode_forecast_outcome_feed_v1 *feed,
                            size_t *cap, int64_t end_unix, bool outcome_true,
                            bool valid)
{
    if (feed->history_count >= FI_FEED_MAX_LINES) {
        feed->history_capped = true;
        return true;
    }
    if (feed->history_count >= *cap) {
        size_t ncap = *cap ? (*cap * 2u) : 64u;
        if (ncap > FI_FEED_MAX_LINES) ncap = FI_FEED_MAX_LINES;
        struct vcs_zcode_forecast_history_point_v1 *grown = zcl_realloc(
            feed->history, ncap * sizeof(*grown), "forecast_feed_history");
        if (!grown) return false;
        feed->history = grown;
        *cap = ncap;
    }
    feed->history[feed->history_count++] =
        (struct vcs_zcode_forecast_history_point_v1){
            .event_end_unix = end_unix,
            .outcome_true = outcome_true,
            .valid = valid,
        };
    return true;
}

static bool fi_push_outcome(
    struct vcs_zcode_forecast_outcome_feed_v1 *feed, size_t *cap,
    const struct vcs_zcode_forecast_outcome_record_v1 *rec)
{
    if (feed->outcome_count >= FI_FEED_MAX_LINES) return true;
    if (feed->outcome_count >= *cap) {
        size_t ncap = *cap ? (*cap * 2u) : 64u;
        if (ncap > FI_FEED_MAX_LINES) ncap = FI_FEED_MAX_LINES;
        struct vcs_zcode_forecast_outcome_record_v1 *grown = zcl_realloc(
            feed->outcomes, ncap * sizeof(*grown), "forecast_feed_outcomes");
        if (!grown) return false;
        feed->outcomes = grown;
        *cap = ncap;
    }
    feed->outcomes[feed->outcome_count++] = *rec;
    return true;
}

static void fi_r1_evidence_root(const struct json_value *obj, uint8_t out[32])
{
    if (fi_json_hex32_opt(obj, "publication_proof", out, false)) return;
    const char *att = NULL;
    if (!fi_nonempty_str(obj, "attempt", &att)) return;
    struct sha3_256_ctx sha;
    sha3_256_init(&sha);
    sha3_256_write(&sha, (const uint8_t *)att, strlen(att));
    sha3_256_finalize(&sha, out);
}

static bool fi_r1_bind_record(const struct json_value *obj,
                              const char *domain_slug, int64_t threshold,
                              int64_t started, int64_t ended, uint8_t oc,
                              struct vcs_zcode_forecast_outcome_record_v1 *rec)
{
    const char *tip = NULL, *base = NULL;
    if (!fi_nonempty_str(obj, "tip", &tip) || !domain_slug || !domain_slug[0])
        return false;
    (void)fi_nonempty_str(obj, "base", &base);

    enum vcs_zcode_forecast_domain kind = VCS_ZCODE_FORECAST_DOMAIN_UNKNOWN;
    uint8_t subj_kind = 0, pred_op = 0;
    if (!vcs_zcode_forecast_domain_parse(domain_slug, &kind, &subj_kind, &pred_op))
        return false;

    char preimage[256];
    int pn = snprintf(preimage, sizeof(preimage), "%s:%s", tip, base ? base : "");
    if (pn <= 0 || (size_t)pn >= sizeof(preimage)) return false;

    memset(rec, 0, sizeof(*rec));
    if (vcs_zcode_forecast_subject_root(subj_kind, (const uint8_t *)preimage,
                                        (size_t)pn, rec->outcome.subject_root) !=
            VCS_ZCODE_FORECAST_OK ||
        vcs_zcode_forecast_question_root(domain_slug, pred_op, threshold, NULL,
                                         NULL, rec->outcome.resolved_basis_root) !=
            VCS_ZCODE_FORECAST_OK)
        return false;

    fi_r1_evidence_root(obj, rec->outcome.evidence_root);
    rec->outcome.resolved_unix = ended;
    rec->outcome.outcome = oc;
    rec->event_start_unix = started;
    return true;
}

static bool fi_parse_r1_row(
    const struct json_value *obj, const char *domain_slug, int64_t threshold,
    struct vcs_zcode_forecast_outcome_feed_v1 *feed,
    size_t *out_cap, size_t *hist_cap)
{
    const char *state = NULL;
    if (!fi_nonempty_str(obj, "state", &state)) return true;
    int64_t started = 0, ended = 0;
    (void)fi_parse_i64_field(obj, "started", 0, &started);
    if (!fi_parse_i64_field(obj, "terminal_recorded_at", 0, &ended))
        (void)fi_parse_i64_field(obj, "landed_at", 0, &ended);

    uint8_t oc = VCS_ZCODE_FORECAST_OUTCOME_UNRESOLVED;
    if (strcmp(state, "landed") == 0) oc = VCS_ZCODE_FORECAST_OUTCOME_TRUE;
    else if (strcmp(state, "failed") == 0) oc = VCS_ZCODE_FORECAST_OUTCOME_FALSE;
    if (oc != VCS_ZCODE_FORECAST_OUTCOME_UNRESOLVED && ended > 0) {
        if (!fi_push_history(feed, hist_cap, ended,
                             oc == VCS_ZCODE_FORECAST_OUTCOME_TRUE, true))
            return false;
    }
    struct vcs_zcode_forecast_outcome_record_v1 rec;
    if (!fi_r1_bind_record(obj, domain_slug, threshold, started, ended, oc, &rec))
        return true;
    return fi_push_outcome(feed, out_cap, &rec);
}

static bool fi_parse_explicit_outcome(
    const struct json_value *obj,
    struct vcs_zcode_forecast_outcome_feed_v1 *feed, size_t *out_cap)
{
    struct vcs_zcode_forecast_outcome_record_v1 rec;
    memset(&rec, 0, sizeof(rec));
    rec.has_forecast_root =
        fi_json_hex32_opt(obj, "forecast_root", rec.outcome.forecast_root, true);
    bool has_subj = fi_json_hex32_opt(obj, "subject_root",
                                      rec.outcome.subject_root, true);
    bool has_basis = fi_json_hex32_opt(obj, "resolved_basis_root",
                                       rec.outcome.resolved_basis_root, true);
    (void)fi_json_hex32_opt(obj, "evidence_root",
                            rec.outcome.evidence_root, true);
    (void)fi_parse_i64_field(obj, "event_start_unix", 0, &rec.event_start_unix);
    (void)fi_parse_i64_field(obj, "resolved_unix", 0, &rec.outcome.resolved_unix);
    rec.outcome.outcome = fi_parse_outcome_val(json_get(obj, "outcome"));
    if (!rec.has_forecast_root && !(has_subj && has_basis)) return true;
    return fi_push_outcome(feed, out_cap, &rec);
}

static bool fi_parse_history_kind(
    const struct json_value *obj, const char *kind,
    struct vcs_zcode_forecast_outcome_feed_v1 *feed, size_t *hist_cap)
{
    if (strcmp(kind, "history_meta") == 0) {
        const struct json_value *cv = json_get(obj, "capped");
        if (cv && cv->type == JSON_BOOL && json_get_bool(cv))
            feed->history_capped = true;
        int64_t omitted = 0;
        if (fi_parse_i64_field(obj, "omitted_rows", 0, &omitted) && omitted > 0)
            feed->history_omitted_rows += (uint64_t)omitted;
        return true;
    }
    int64_t end_u = 0;
    (void)fi_parse_i64_field(obj, "event_end_unix", 0, &end_u);
    uint8_t oc = fi_parse_outcome_val(json_get(obj, "outcome"));
    const struct json_value *vv = json_get(obj, "valid");
    bool valid = (!vv || (vv->type == JSON_BOOL && json_get_bool(vv))) &&
        oc != VCS_ZCODE_FORECAST_OUTCOME_UNRESOLVED;
    return fi_push_history(feed, hist_cap, end_u,
                           oc == VCS_ZCODE_FORECAST_OUTCOME_TRUE, valid);
}

static bool fi_parse_feed_object(
    const struct json_value *obj, const char *domain_slug, int64_t threshold,
    struct vcs_zcode_forecast_outcome_feed_v1 *feed,
    size_t *out_cap, size_t *hist_cap)
{
    const char *kind = NULL;
    if (fi_nonempty_str(obj, "kind", &kind) &&
        (strcmp(kind, "history_meta") == 0 || strcmp(kind, "history") == 0))
        return fi_parse_history_kind(obj, kind, feed, hist_cap);
    if (json_get(obj, "state") != NULL)
        return fi_parse_r1_row(obj, domain_slug, threshold, feed,
                               out_cap, hist_cap);
    return fi_parse_explicit_outcome(obj, feed, out_cap);
}

static bool fi_process_feed_line(
    const char *line, const char *domain_slug, int64_t threshold,
    struct vcs_zcode_forecast_outcome_feed_v1 *out,
    size_t *out_cap, size_t *hist_cap)
{
    size_t off = strspn(line, " \t\r\n");
    const char *p = line + off;
    if (*p == '\0') return true;
    struct json_value parsed;
    json_init(&parsed);
    bool ok = true;
    if (json_read(&parsed, p, strlen(p)) && parsed.type == JSON_OBJ)
        ok = fi_parse_feed_object(&parsed, domain_slug, threshold,
                                  out, out_cap, hist_cap);
    else
        out->history_omitted_rows++;
    json_free(&parsed);
    return ok;
}

static bool fi_drain_overlong_line(FILE *f, const char *line, size_t cap)
{
    size_t len = strlen(line);
    if (len < cap - 1u || line[len - 1u] == '\n') return false;
    int ch = fgetc(f);
    if (ch == EOF) return false;
    while (ch != EOF && ch != '\n') ch = fgetc(f);
    return true;
}

bool vcs_zcode_forecast_outcome_feed_load_jsonl(
    const char *path, const char *domain_slug, int64_t threshold,
    struct vcs_zcode_forecast_outcome_feed_v1 *out)
{
    if (!out) return false;
    memset(out, 0, sizeof(*out));
    if (!path || !path[0]) return false;

    FILE *f = fopen(path, "r");
    if (!f) return false;

    char line[FI_FEED_MAX_LINE_BYTES];
    size_t out_cap = 0, hist_cap = 0, lines = 0;
    bool ok = true;
    while (ok && fgets(line, sizeof(line), f) != NULL) {
        if (++lines > FI_FEED_MAX_LINES) {
            out->history_capped = true;
            break;
        }
        if (fi_drain_overlong_line(f, line, sizeof(line))) {
            out->history_omitted_rows++;
            continue;
        }
        ok = fi_process_feed_line(line, domain_slug, threshold,
                                  out, &out_cap, &hist_cap);
    }
    fclose(f);
    if (!ok) vcs_zcode_forecast_outcome_feed_free(out);
    return ok;
}

void vcs_zcode_forecast_outcome_feed_free(
    struct vcs_zcode_forecast_outcome_feed_v1 *feed)
{
    if (!feed) return;
    free(feed->outcomes);
    free(feed->history);
    memset(feed, 0, sizeof(*feed));
}
