/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: the compact outcome projection of `dev land status`; see the header. */

#include "command/native_dev_land_status_compact.h"
#include "engine/engine_receipt.h"

#include <stddef.h>
#include <stdio.h>
#include <string.h>

size_t dlsc_first(size_t n)
{
    return n > DLSC_ROWS ? n - DLSC_ROWS : 0;
}

/* Copy at most limit bytes, backing up to a character boundary and
 * marking the cut, so the pushed text stays valid UTF-8. */
static void dlsc_cap_detail(const char *in, char *out, size_t limit)
{
    size_t n = strlen(in);
    if (n <= limit) {
        memcpy(out, in, n + 1);
        return;
    }
    n = limit;
    while (n > 0 && ((unsigned char)in[n] & 0xC0u) == 0x80u)
        n--;
    memcpy(out, in, n);
    memcpy(out + n, "...", 4);
}

static bool dlsc_push_short(struct json_value *item, const char *key,
                            const char *hex)
{
    char shortv[13];
    (void)snprintf(shortv, sizeof(shortv), "%.12s", hex);
    return json_push_kv_str(item, key, shortv);
}

static bool dlsc_push_failure(struct json_value *item, const struct dl_row *r)
{
    char detail[DLSC_DETAIL_MAX + 4];
    char next[1100];
    dlsc_cap_detail(r->detail, detail, DLSC_DETAIL_MAX);
    return json_push_kv_str(item, "dimension", r->dimension) &&
           json_push_kv_str(item, "detail", detail) &&
           json_push_kv_str(item, "log_path", r->log_path) &&
           (!dl_row_next_text(r, r->state, next, sizeof(next)) ||
            json_push_kv_str(item, "next_action", next));
}

bool dlsc_push_row(struct json_value *arr, const struct dl_row *r)
{
    struct json_value item;
    bool landed = strcmp(r->state, "landed") == 0;
    bool ok;
    json_init(&item);
    json_set_object(&item);
    ok = json_push_kv_int(&item, "seq", r->seq) &&
         json_push_kv_str(&item, "state", r->state) &&
         dlsc_push_short(&item, "tip", r->tip) &&
         json_push_kv_int(&item, "attempt", r->attempt) &&
         (!landed || dlsc_push_short(&item, "tip_pushed", r->pushed)) &&
         (landed || dlsc_push_failure(&item, r)) &&
         json_push_back(arr, &item);
    json_free(&item);
    return ok;
}

static bool dlsc_queue_row(struct json_value *item, const struct dl_row *r)
{
    json_set_object(item);
    return json_push_kv_int(item, "seq", r->seq) &&
           json_push_kv_int(item, "priority_seq", r->priority_seq) &&
           json_push_kv_bool(item, "publication_hold", r->publication_hold) &&
           json_push_kv_str(item, "tip", r->tip) &&
           json_push_kv_str(item, "ts", r->ts) &&
           json_push_kv_int(item, "attempt", r->attempt) &&
           json_push_kv_str(item, "note", r->note) &&
           json_push_kv_str(item, "train_intent", r->proof_intent) &&
           json_push_kv_str(item, "train_commit", r->train_commit) &&
           json_push_kv_str(item, "phase", r->phase) &&
           dl_stack_status(item, r->stack_base, r->stack_cuts);
}

/* The array brackets are already in the base size. */
static bool dlsc_charge_row(const struct json_value *row, bool comma,
                             size_t *remaining)
{
    size_t bytes = json_write(row, NULL, 0) + (comma ? 1u : 0u);
    if (bytes > *remaining)
        return false;
    *remaining -= bytes;
    return true;
}

static bool dlsc_queue_suffix(struct json_value *out, const struct dl_row *rows,
                              size_t nrows, size_t *remaining)
{
    for (size_t i = nrows; i > 0; i--) {
        if (strcmp(rows[i - 1].state, "queued") != 0)
            continue;
        struct json_value row = {0};
        bool ok = dlsc_queue_row(&row, &rows[i - 1]);
        bool fits = ok && dlsc_charge_row(&row, json_size(out) > 0, remaining);
        if (fits)
            ok = json_push_back(out, &row);
        json_free(&row);
        if (!ok)
            return false;
        if (!fits)
            break;
    }
    size_t n = json_size(out);
    for (size_t i = 0; i < n / 2; i++) {
        struct json_value swap = out->children[i];
        out->children[i] = out->children[n - 1 - i];
        out->children[n - 1 - i] = swap;
    }
    return true;
}

static bool dlsc_push_excerpt(struct json_value *item, struct json_value *screen,
                              const char *excerpt, size_t *remaining)
{
    if (!excerpt[0]) return true;
    static const char heading[] = "\nFailure excerpt:\n";
    struct json_value text = {.type = JSON_STR, .val.s = (char *)excerpt};
    size_t escaped = json_write(&text, NULL, 0);
    size_t cost = sizeof(",\"failure_excerpt\":") - 1 + escaped;
    if (screen)
        cost += sizeof(heading) - 1 + escaped; /* Two newlines offset the string quotes. */
    if (cost > *remaining) return true;
    if (!json_push_kv(item, "failure_excerpt", &text)) return false;
    if (screen) {
        char joined[DLSC_SCREEN_CAP + sizeof(heading) + DLSC_EXCERPT_MAX];
        int n = snprintf(joined, sizeof(joined), "%s%s%s", json_get_str(screen),
                         heading, excerpt);
        if (n < 0 || (size_t)n >= sizeof(joined)) return false;
        json_set_str(screen, joined);
        if (screen->type != JSON_STR) return false;
    }
    *remaining -= cost;
    return true;
}

static bool dlsc_outcome_suffix(struct json_value *out, const struct json_value *rows,
                                bool selected, size_t *remaining,
                                struct json_value *screen, const char *excerpt)
{
    size_t n = json_size(rows), first = n;
    const struct json_value *mine = selected ? json_at(rows, 0) : NULL;
    if (mine && dlsc_charge_row(mine, false, remaining)) {
        if (!json_push_back(out, mine) ||
            !dlsc_push_excerpt(&out->children[0], screen, excerpt, remaining))
            return false;
    }
    while (first > (mine ? 1u : 0u) &&
           dlsc_charge_row(json_at(rows, first - 1), first < n || json_size(out) > 0,
                           remaining))
        --first;
    for (size_t i = first; i < n; i++)
        if (!json_push_back(out, json_at(rows, i)))
            return false;
    return true;
}

static bool dlsc_row_fields(struct json_value *data, size_t queued_count, bool compact)
{
    struct json_value empty = {.type = JSON_ARR};
    return json_push_kv(data, "queued", &empty) &&
           json_push_kv(data, "outcomes", &empty) &&
           json_push_kv_int(data, "queued_omitted", (int64_t)queued_count) &&
           (!compact || json_push_kv_str(data, "outcomes_full",
                            "z23-dev dev land status --input='{\"json\":true}' requests "
                            "the full outcome tail with signatures and full tips"));
}

bool dlsc_fit_rows(struct json_value *data, size_t budget,
                   const struct dl_row *rows, size_t nrows, size_t queued_count,
                   const struct json_value *outcomes, size_t outcome_count,
                   bool selected_outcome, bool compact, const char *excerpt)
{
    if (!dlsc_row_fields(data, queued_count, compact))
        return false;
    struct json_value *shown_outcomes = json_get_mut(data, "outcomes");
    struct json_value *shown_queue = json_get_mut(data, "queued");
    size_t base = json_write(data, NULL, 0);
    /* Reserve the counter for up to ten tail rows and one selected row. */
    size_t counter = sizeof(",\"outcomes_omitted\":11") - 1;
    if (base > budget || counter > budget - base)
        return false;
    size_t remaining = budget - base - counter;
    if (!dlsc_outcome_suffix(shown_outcomes, outcomes, selected_outcome, &remaining,
                             json_get_mut(data, "screen"), excerpt) ||
        !dlsc_queue_suffix(shown_queue, rows, nrows, &remaining))
        return false;
    json_set_int(json_get_mut(data, "queued_omitted"),
                 (int64_t)(queued_count - json_size(shown_queue)));
    size_t omitted = outcome_count - json_size(shown_outcomes);
    return (!compact && !omitted) ||
           json_push_kv_int(data, "outcomes_omitted", (int64_t)omitted);
}

/* ── "did MY submission land?" ─────────────────────────────────────────── */

static bool dlsc_hex_prefix(const char *s)
{
    size_t n = strlen(s);
    if (n < 12 || n > 64)
        return false;
    for (size_t i = 0; i < n; i++)
        if (!((s[i] >= '0' && s[i] <= '9') || (s[i] >= 'a' && s[i] <= 'f')))
            return false;
    return true;
}

static const char *dlsc_str_in(const struct json_value *input, const char *key)
{
    const struct json_value *v = json_get(input, key);
    return v && v->type == JSON_STR && json_get_str(v)[0] ? json_get_str(v)
                                                          : NULL;
}

void dlsc_hit_init(struct dlsc_hit *hit, const struct json_value *input)
{
    const struct json_value *v;
    const char *tip, *note;
    memset(hit, 0, offsetof(struct dlsc_hit, o_row));
    if (!input)
        return;
    v = json_get(input, "seq");
    if (v && v->type == JSON_INT && json_get_int(v) >= 1) {
        hit->seq = json_get_int(v);
        hit->unit_dir = dlsc_str_in(input, "unit_dir");
    }
    tip = hit->seq ? NULL : dlsc_str_in(input, "tip");
    note = hit->seq || tip ? NULL : dlsc_str_in(input, "note");
    if (tip && dlsc_hex_prefix(tip))
        (void)snprintf(hit->tip, sizeof(hit->tip), "%s", tip);
    else if (tip)
        hit->bad_tip = true;
    if (note)
        (void)snprintf(hit->note, sizeof(hit->note), "%s", note);
    hit->active = hit->seq || hit->tip[0] || hit->bad_tip || hit->note[0];
}

static bool dlsc_matches(const struct dlsc_hit *hit, const struct dl_row *r)
{
    if (hit->seq)
        return r->seq == hit->seq;
    if (hit->tip[0])
        return strncmp(r->tip, hit->tip, strlen(hit->tip)) == 0;
    return hit->note[0] && strcmp(r->note, hit->note) == 0;
}

void dlsc_hit_queue(struct dlsc_hit *hit, const struct dl_row *r)
{
    bool live = strcmp(r->state, "queued") == 0 ||
                strcmp(r->state, "inflight") == 0;
    if (!hit->active || !live || !dlsc_matches(hit, r) ||
        (hit->q_found && r->seq < hit->q_seq))
        return;
    hit->q_found = true;
    hit->q_seq = r->seq;
    (void)snprintf(hit->q_state, sizeof(hit->q_state), "%s", r->state);
    (void)snprintf(hit->q_base, sizeof(hit->q_base), "%s", r->base);
    (void)snprintf(hit->q_local, sizeof(hit->q_local), "%s", r->local);
    (void)snprintf(hit->q_tree, sizeof(hit->q_tree), "%s", r->tree);
    (void)snprintf(hit->q_intent, sizeof(hit->q_intent), "%s", r->proof_intent);
    (void)snprintf(hit->q_target, sizeof(hit->q_target), "%s", r->publication_target);
    (void)snprintf(hit->q_proof, sizeof(hit->q_proof), "%s", r->publication_proof);
    (void)snprintf(hit->q_member, sizeof(hit->q_member), "%s", r->train_commit);
    hit->q_signed = strlen(r->publication_signature) == 128 &&
                    strlen(r->publication_signer) == 64;
}

static bool dlsc_publication_shape(const struct dlsc_hit *hit, const struct dl_row *r)
{
    return hit->q_found && !hit->published_seq && hit->q_signed &&
        r->seq != hit->q_seq && !strcmp(r->state, "landed") &&
        dl_sha_ok(hit->q_base) && dl_sha_ok(hit->q_local) &&
        dl_sha_ok(hit->q_tree) && dl_sha_ok(hit->q_member) &&
        hit->q_intent[0] && strlen(hit->q_target) == 64 &&
        strlen(hit->q_proof) == 64;
}

static bool dlsc_publication_pair(const struct dlsc_hit *hit, const struct dl_row *r)
{
    return strlen(r->remote_signature) == 128 && strlen(r->remote_signer) == 64 &&
        dl_sha_ok(r->remote_tip) &&
        !strcmp(hit->q_base, r->base) && !strcmp(hit->q_local, r->local) &&
        !strcmp(hit->q_tree, r->tree) && !strcmp(hit->q_intent, r->proof_intent) &&
        !strcmp(hit->q_target, r->publication_target) &&
        !strcmp(hit->q_proof, r->publication_proof);
}

void dlsc_hit_outcome(struct dlsc_hit *hit, const struct dl_row *r)
{
    /* This is recorded train evidence, not this member's own receipt. */
    if (dlsc_publication_shape(hit, r) && dlsc_publication_pair(hit, r)) {
        hit->published_seq = r->seq;
        hit->published_row = *r;
        (void)snprintf(hit->published_tip, sizeof(hit->published_tip), "%s", r->remote_tip);
    }
    if (!hit->active || !dlsc_matches(hit, r) ||
        (hit->o_found && r->seq < hit->o_row.seq))
        return;
    hit->o_found = true;
    hit->o_row = *r;
}

enum dlsc_where dlsc_hit_where(const struct dlsc_hit *hit)
{
    if (hit->q_found && (!hit->o_found || hit->q_seq >= hit->o_row.seq))
        return strcmp(hit->q_state, "inflight") == 0 ? DLSC_IN_FLIGHT
                                                     : DLSC_QUEUED;
    return hit->o_found ? DLSC_OUTCOME : DLSC_UNKNOWN;
}

bool dlsc_hit_is_listed(const struct dlsc_hit *hit, const struct dl_row *r)
{
    return hit->active && dlsc_hit_where(hit) == DLSC_OUTCOME &&
           hit->o_row.seq == r->seq;
}

static const char *dlsc_where_name(enum dlsc_where w)
{
    static const char *const names[] = {"unknown", "queued", "in_flight",
                                        "outcome"};
    return names[w];
}

static const char *dlsc_where_hint(const struct dlsc_hit *hit, enum dlsc_where w)
{
    if (w == DLSC_OUTCOME)
        return "this submission has an outcome; match by seq or tip "
               "(the submitted commit), never tip_pushed";
    if (w == DLSC_UNKNOWN)
        return hit->bad_tip ? "tip must be at least 12 lowercase hex "
                              "characters of the submitted commit"
                            : "no queue row or outcome matches: not submitted "
                              "here, or the seq/tip/note is wrong";
    return "still in the queue: poll status again; no outcome exists yet";
}

static const struct json_value *dlsc_train_member(const struct json_value *data,
                                                  const struct dlsc_hit *hit)
{
    const struct json_value *flight = json_get(data, "in_flight");
    const struct json_value *head = flight ? json_get(flight, "seq") : NULL;
    const struct json_value *phase = flight ? json_get(flight, "phase") : NULL;
    const struct json_value *intent = flight ? json_get(flight, "proof_intent") : NULL;
    return head && head->type == JSON_INT && json_get_int(head) > 0 &&
           json_get_int(head) != hit->q_seq && phase && phase->type == JSON_STR &&
           hit->q_intent[0] && strcmp(json_get_str(intent), hit->q_intent) == 0
           ? flight : NULL;
}

/* Optional historical identifiers are facts from this terminal row, not proof. */
static bool dlsc_conflict_identity(struct json_value *obj, const struct dl_row *row)
{
    if (strcmp(row->state, "conflict")) return true;
    return (!row->tip[0] || json_push_kv_str(obj, "submitted_tip", row->tip)) &&
           (row->attempt <= 0 || json_push_kv_int(obj, "attempt", row->attempt)) &&
           (!row->base[0] || json_push_kv_str(obj, "base", row->base)) &&
           (!dl_sha_ok(row->prechecked) ||
            json_push_kv_str(obj, "prechecked_main", row->prechecked));
}

/* Some train members share a publication but have no attempt of their own. */
static bool dlsc_recorded_attempt(struct json_value *proof, const struct dl_row *r)
{
    struct json_value life = {0}, missing = {0};
    const struct json_value *id = NULL;
    if (!r->lifecycle_overflow && r->lifecycle[0] &&
        json_read(&life, r->lifecycle, strlen(r->lifecycle)) && life.type == JSON_OBJ) {
        for (size_t i = 0; i < life.num_children; i++) {
            if (strcmp(life.keys[i], "proof_attempt_id")) continue;
            if (id) { id = NULL; break; }
            id = &life.children[i];
        }
    }
    const char *s = id && id->type == JSON_STR ? json_get_str(id) : NULL;
    bool valid = s && strlen(s) == 64 && strspn(s, "0123456789abcdef") == 64;
    bool ok = json_push_kv(proof, "proof_attempt_id", valid ? id : &missing);
    json_free(&life);
    return ok;
}

static bool dlsc_proof_fields(struct json_value *proof, const struct dl_row *r, bool failed)
{
    json_set_object(proof);
    if (!json_push_kv_str(proof, "submitted_tip", r->tip) ||
        !json_push_kv_str(proof, "local_commit", r->local) ||
        !json_push_kv_str(proof, "remote_base", r->base) ||
        !dlsc_recorded_attempt(proof, r)) return false;
    if (failed)
        return json_push_kv_str(proof, "attempt", r->failed_proof.attempt) &&
               json_push_kv_str(proof, "request_sha3", r->failed_proof.request) &&
               json_push_kv_str(proof, "archive_sha3", r->failed_proof.archive);
    return json_push_kv_str(proof, "publication_proof", r->publication_proof) &&
           json_push_kv_str(proof, "remote_source", r->remote_source);
}

/* Historical locators only. The queue parser discards incomplete failure
 * bindings and checks the attempt against local/base. Never query the latest
 * attempt for that pair: it can describe a different retry. */
static bool dlsc_recorded_proof(struct json_value *obj, const struct dl_row *r)
{
    bool failed = !strcmp(r->state, "failed");
    if (!failed && strcmp(r->state, "landed")) return true;
    struct json_value proof = {0};
    if (r->attempt > 0 && !json_push_kv_int(obj, "queue_attempt", r->attempt)) return false;
    bool bound = failed ? r->failed_proof.attempt[0] != 0 :
                 r->publication_proof[0] && r->remote_source[0];
    bool ok = true;
    if (bound && dl_sha_ok(r->tip) && dl_sha_ok(r->local) && dl_sha_ok(r->base))
        ok = dlsc_proof_fields(&proof, r, failed);
    else if (dl_sha_ok(r->tip))
        ok = json_push_kv_str(obj, "tip", r->tip);
    if (ok) ok = json_push_kv(obj, "recorded_proof", &proof);
    json_free(&proof);
    return ok;
}

static bool dlsc_mine_outcome(struct json_value *obj, const struct dl_row *row)
{
    char next[1100];
    char detail[DLSC_DETAIL_MAX + 4];
    dlsc_cap_detail(row->detail, detail, DLSC_DETAIL_MAX);
    return dlsc_conflict_identity(obj, row) &&
           dlsc_recorded_proof(obj, row) &&
           (!row->pushed[0] || json_push_kv_str(obj, "tip_pushed", row->pushed)) &&
           (!row->log_path[0] || json_push_kv_str(obj, "log_path", row->log_path)) &&
           (!row->dimension[0] || json_push_kv_str(obj, "dimension", row->dimension)) &&
           (!detail[0] || json_push_kv_str(obj, "detail", detail)) &&
           (!dl_row_next_text(row, row->state, next, sizeof(next)) ||
            json_push_kv_str(obj, "outcome_action", next));
}

static bool dlsc_proof_field(const struct json_value *value)
{
    return value && value->type == JSON_STR && json_get_str(value)[0];
}

/* Only the selected flight head owns this exact proof pair. */
static bool dlsc_mine_proof(struct json_value *obj, const struct json_value *flight,
                            const struct dlsc_hit *hit, enum dlsc_where where)
{
    const struct json_value *seq = json_get(flight, "seq");
    const struct json_value *step = json_get(flight, "proof_step");
    if (where != DLSC_IN_FLIGHT || !seq || json_get_int(seq) != hit->q_seq ||
        !step || step->type != JSON_OBJ) return true;
    const struct json_value *root = json_get(step, "root");
    const struct json_value *local = json_get(step, "local_commit");
    const struct json_value *base = json_get(step, "remote_base");
    if (!dlsc_proof_field(root) || !dlsc_proof_field(local) ||
        !dlsc_proof_field(base)) return true;
    struct json_value request = {0}, input = {0};
    json_set_object(&request); json_set_object(&input);
    bool ok = json_push_kv(&input, "root", root) &&
              json_push_kv(&input, "local_commit", local) &&
              json_push_kv(&input, "remote_base", base) &&
              json_push_kv_str(&request, "command", "dev.proof.status") &&
              json_push_kv(&request, "input", &input) &&
              json_push_kv(obj, "proof_status_request", &request);
    json_free(&input); json_free(&request);
    return ok;
}

static bool dlsc_mine_action(struct json_value *obj, const struct json_value *data,
                             const struct dlsc_hit *hit, enum dlsc_where w,
                             const struct json_value *train)
{
    const struct dl_row *row = &hit->o_row;
    const char *action = "check_submission";
    if (w == DLSC_QUEUED) action = train ? "wait_for_train" : "wait_for_outcome";
    else if (w == DLSC_IN_FLIGHT) action = "wait_for_outcome";
    else if (w == DLSC_OUTCOME)
        action = strcmp(row->state, "landed") == 0 ? "complete" : "inspect_outcome";
    if (!json_push_kv_str(obj, "next_action", action)) return false;
    if (w == DLSC_OUTCOME)
        return dlsc_mine_outcome(obj, row);
    /* Context only: this flight is not necessarily blocking the row. */
    const struct json_value *flight = json_get(data, "in_flight");
    const struct json_value *seq = flight ? json_get(flight, "seq") : NULL;
    const struct json_value *phase = flight ? json_get(flight, "phase") : NULL;
    return (w != DLSC_QUEUED && w != DLSC_IN_FLIGHT) || !seq ||
           (json_push_kv(obj, "in_flight_seq", seq) &&
            (!phase || json_push_kv(obj, "in_flight_phase", phase)));
}

static bool dlsc_token_fields(struct json_value *item, const struct engine_attempt_usage *u)
{
    return json_push_kv_int_or_null(item, "total_prompt_tokens", u->prompt_tokens >= 0, u->prompt_tokens) &&
           json_push_kv_int_or_null(item, "total_completion_tokens", u->completion_tokens >= 0, u->completion_tokens) &&
           json_push_kv_int_or_null(item, "total_cache_read_input_tokens", u->cache_read_input_tokens >= 0, u->cache_read_input_tokens) &&
           json_push_kv_int_or_null(item, "total_cache_creation_input_tokens", u->cache_creation_input_tokens >= 0, u->cache_creation_input_tokens) &&
           json_push_kv_int_or_null(item, "total_reasoning_tokens", u->reasoning_tokens >= 0, u->reasoning_tokens) &&
           json_push_kv_int_or_null(item, "total_reported_tokens", u->total_reported_tokens >= 0, u->total_reported_tokens);
}

static bool dlsc_attempt_fields(struct json_value *item, const char *dir, const char *tip)
{
    const char *task = json_get_str(json_get(item, "task_sha3"));
    const char *hash = json_get_str(json_get(item, "receipt_sha3"));
    struct engine_attempt_ref ref = {0};
    if (strlen(task) == 64 && strlen(hash) == 64) {
        memcpy(ref.task_sha3, task, sizeof(ref.task_sha3));
        memcpy(ref.receipt_sha3, hash, sizeof(ref.receipt_sha3));
    }
    struct engine_attempt_usage usage;
    bool verified = engine_receipt_attempt_usage(dir, json_get_str(json_get(item, "role")),
        json_get_str(json_get(item, "attempt_id")), tip, &ref, &usage);
    return json_push_kv_bool(item, "receipt_verified", verified) && dlsc_token_fields(item, &usage);
}

/* Only an exact landed selection supplies a candidate identity and refs.
 * Repeated inspections observe the same receipt; no totals are accumulated. */
static bool dlsc_attempts(struct json_value *mine, const struct dlsc_hit *hit, enum dlsc_where where)
{
    if (!hit->unit_dir) return true;
    struct json_value refs = {0};
    bool ok = true;
    if (where == DLSC_OUTCOME && !strcmp(hit->o_row.state, "landed") && hit->o_row.engine_refs[0]) {
        const char *packed = hit->o_row.engine_refs;
        ok = json_read(&refs, packed, strlen(packed)) && refs.type == JSON_ARR;
        for (size_t i = 0; ok && i < refs.num_children; i++)
            ok = dlsc_attempt_fields(&refs.children[i], hit->unit_dir, hit->o_row.tip);
    }
    ok = ok && json_push_kv(mine, "attempt_usage", &refs);
    json_free(&refs);
    return ok;
}

static bool dlsc_mine_train(struct json_value *obj, const struct json_value *train)
{
    return !train || (json_push_kv_int(obj, "train_head_seq", json_get_int(json_get(train, "seq"))) &&
                      json_push_kv_str(obj, "train_phase", json_get_str(json_get(train, "phase"))));
}

static bool dlsc_mine_publication(struct json_value *obj, const struct dlsc_hit *hit,
                                  enum dlsc_where where)
{
    struct json_value info;
    bool ok;
    if (where != DLSC_QUEUED || !hit->published_seq ||
        (hit->o_found && hit->o_row.seq == hit->q_seq)) return true;
    json_init(&info);
    json_set_object(&info);
    ok = json_push_kv_str(&info, "state", "recorded_published") &&
         json_push_kv_int(&info, "via_seq", hit->published_seq) &&
         json_push_kv_str(&info, "published_tip", hit->published_tip) &&
         json_push_kv_str(&info, "member_receipt", "pending") &&
         json_push_kv(obj, "train_publication", &info);
    json_free(&info);
    return ok;
}

static const char *dlsc_mine_hint(const struct dlsc_hit *hit, enum dlsc_where w,
                                  const struct json_value *train)
{
    if (w == DLSC_QUEUED && hit->published_seq &&
        !(hit->o_found && hit->o_row.seq == hit->q_seq))
        return "signed proof tree published via another row; this member's receipt is pending";
    return train ? "train member: see in_flight for the exact candidate and proof phase"
                 : dlsc_where_hint(hit, w);
}

static bool dlsc_push_selection(struct json_value *data, const struct dlsc_hit *hit,
                                struct json_value *batch)
{
    struct json_value obj;
    enum dlsc_where w = dlsc_hit_where(hit);
    long long seq = hit->seq;
    const char *state = "unknown";
    bool ok;
    if (w == DLSC_OUTCOME) {
        seq = hit->o_row.seq;
        state = hit->o_row.state;
    } else if (w != DLSC_UNKNOWN) {
        seq = hit->q_seq;
        state = hit->q_state;
    }
    const struct json_value *train = w == DLSC_QUEUED
                                      ? dlsc_train_member(data, hit) : NULL;
    json_init(&obj);
    json_set_object(&obj);
    ok = (seq <= 0 || json_push_kv_int(&obj, "seq", seq)) &&
         json_push_kv_str(&obj, "where", dlsc_where_name(w)) &&
         json_push_kv_str(&obj, "state", state) &&
         json_push_kv_str(&obj, "hint", dlsc_mine_hint(hit, w, train)) &&
         dlsc_mine_train(&obj, train) &&
         dlsc_mine_publication(&obj, hit, w) &&
         dlsc_mine_action(&obj, data, hit, w, train) &&
         dlsc_mine_proof(&obj, json_get(data, "in_flight"), hit, w) &&
         dlsc_attempts(&obj, hit, w) &&
         (batch ? json_push_back(batch, &obj) : json_push_kv(data, "mine", &obj));
    json_free(&obj);
    return ok;
}

bool dlsc_push_mine(struct json_value *data, const struct dlsc_hit *hit)
{
    return !hit->active || dlsc_push_selection(data, hit, NULL);
}

bool dlsc_push_submissions(struct json_value *data, const struct dlsc_hit *hits, size_t count)
{
    struct json_value batch = {0};
    json_set_array(&batch);
    bool ok = true;
    for (size_t i = 0; ok && i < count; i++)
        ok = dlsc_push_selection(data, &hits[i], &batch);
    if (ok) ok = json_push_kv(data, "submissions", &batch);
    json_free(&batch);
    return ok;
}

/* Copy one scalar member of `from` into `to` when it is present. */
static bool dlsc_brief_copy(struct json_value *to, const struct json_value *from,
                            const char *key)
{
    const struct json_value *v = json_get(from, key);
    return !v || json_push_kv(to, key, v);
}

static bool dlsc_brief_flight(struct json_value *out, const struct json_value *data)
{
    const struct json_value *fl = json_get(data, "in_flight");
    struct json_value o;
    bool ok;
    if (!fl || json_get(fl, "seq") == NULL)
        return true;
    json_init(&o);
    json_set_object(&o);
    ok = dlsc_brief_copy(&o, fl, "seq") && dlsc_brief_copy(&o, fl, "phase") &&
         dlsc_brief_copy(&o, fl, "elapsed_s") && json_push_kv(out, "in_flight", &o);
    json_free(&o);
    return ok;
}

bool dlsc_brief_replace(struct json_value *data)
{
    struct json_value out;
    int64_t queued_count = json_get_int(json_get(data, "queued_count"));
    bool ok;
    json_init(&out);
    json_set_object(&out);
    ok = json_push_kv_str(&out, "leaf", "dev.land") &&
         json_push_kv_int(&out, "queued_count", queued_count) &&
         json_push_kv_int(&out, "queued_omitted", queued_count) &&
         dlsc_brief_flight(&out, data) && dlsc_brief_copy(&out, data, "mine") &&
         dlsc_brief_copy(&out, data, "submissions") &&
         dlsc_brief_copy(&out, data, "incident");
    if (!ok) {
        json_free(&out);
        return false;
    }
    json_free(data);
    *data = out;
    return true;
}

bool dlsc_record_recent(const struct dl_row *row, void *context)
{
    struct dlsc_recent *recent = context;
    if (!strcmp(row->state, "landed"))
        recent->rows[recent->landed++ % DLSC_LANDED] = *row;
    else if (!strcmp(row->state, "failed"))
        recent->rows[DLSC_LANDED + recent->failed++ % DLSC_FAILED] = *row;
    return true;
}

static bool dlsc_recent_row(struct json_value *array, const struct dl_row *row)
{
    struct json_value item = {0};
    json_set_object(&item);
    bool ok = json_push_kv_int(&item, "seq", row->seq);
    if (!strcmp(row->state, "landed")) {
        ok = ok && dlsc_push_short(&item, "tip_pushed", row->pushed);
    } else {
        char detail[121];
        if (strlen(row->detail) > 120)
            dlsc_cap_detail(row->detail, detail, sizeof(detail) - 4);
        else
            memcpy(detail, row->detail, strlen(row->detail) + 1);
        ok = ok && json_push_kv_str(&item, "dimension", row->dimension) &&
             json_push_kv_str(&item, "detail", detail);
    }
    ok = ok && json_push_back(array, &item);
    json_free(&item);
    return ok;
}

static bool dlsc_recent_array(struct json_value *data, const char *key,
                              const struct dl_row *rows, size_t total, size_t capacity)
{
    struct json_value array = {0};
    json_set_array(&array);
    bool ok = true;
    for (size_t i = total > capacity ? total - capacity : 0; ok && i < total; i++)
        ok = dlsc_recent_row(&array, &rows[i % capacity]);
    ok = ok && json_push_kv(data, key, &array);
    json_free(&array);
    return ok;
}

static bool dlsc_coordinator_flight(struct json_value *data, const struct dl_row *row,
                                    long long now)
{
    struct json_value item = {0};
    bool ok = true;
    if (row) {
        json_set_object(&item);
        ok = json_push_kv_int(&item, "seq", row->seq) &&
             dlsc_push_short(&item, "tip", row->tip) &&
             json_push_kv_str(&item, "phase", row->phase) &&
             json_push_kv_int(&item, "elapsed_s", now > row->started ? now - row->started : 0);
    }
    ok = ok && json_push_kv(data, "in_flight", &item);
    json_free(&item);
    return ok;
}

static bool dlsc_queued_seqs(struct json_value *data, const struct dl_row *rows, size_t nrows)
{
    struct json_value array = {0};
    json_set_array(&array);
    bool ok = true;
    for (size_t i = 0; ok && i < nrows && array.num_children < 32; i++) {
        if (strcmp(rows[i].state, "queued")) continue;
        struct json_value seq = {0};
        json_set_int(&seq, rows[i].seq);
        ok = json_push_back(&array, &seq);
    }
    ok = ok && json_push_kv(data, "queued_seqs", &array);
    json_free(&array);
    return ok;
}

bool dlsc_coordinator(struct json_value *data, const struct dlsc_recent *recent,
                      const struct dl_row *rows, size_t nrows, size_t queued,
                      long long now, const char *incident, size_t budget)
{
    return json_push_kv_str(data, "leaf", "dev.land") &&
           json_push_kv_bool(data, "brief", true) &&
           dlsc_coordinator_flight(data, recent->flight, now) &&
           json_push_kv_int(data, "queued_count", (int64_t)queued) &&
           dlsc_queued_seqs(data, rows, nrows) &&
           dlsc_recent_array(data, "recent_landed", recent->rows, recent->landed, DLSC_LANDED) &&
           dlsc_recent_array(data, "recent_failed", recent->rows + DLSC_LANDED,
                             recent->failed, DLSC_FAILED) &&
           json_push_kv_str(data, "incident", incident) && json_write(data, NULL, 0) <= budget;
}
