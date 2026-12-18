// one-result-type-ok:refusals-travel-as-named-tokens — the parser reads an
// UNTRUSTED peer document, so its refusal must be allocation-free and
// caller-visible: it lands in reason_out as a static token. A formatted
// zcl_result on that path would be a log-flood surface, not a better answer.
/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * mesh_observation serialization — ONE emitter and ONE bounded parser.
 *
 * The same mesh_observation_emit_json() feeds both the dumpstate body
 * (`ops state --subsystem=mesh_observation`) and the document served at
 * <self>.onion/observation.json, so the two can never drift apart.
 *
 * Enums cross the wire as the static token strings below, never as
 * integers: a reader on an older build sees "deadline_expired" and can
 * refuse it BY NAME rather than mis-decoding a number.
 *
 * The emitted document contains no `pass`, no `fail`, no `verdict`, no
 * `healthy`, no aggregate "good peers" count, and deliberately no
 * `reachable` boolean. A measurement is always published beside the budget
 * that bounded it, and a peer's claim is always published as a claim.
 *
 * mesh_observation_parse_json() reads an UNTRUSTED peer document. Every
 * refusal is a distinct static token and leaves the caller's struct
 * completely unmodified — a malformed field is never guessed at, and a
 * short read is never rounded up to a healthy-looking record.
 */

#include "services/mesh_observation.h"

#include "json/json.h"
#include "zutf8/zutf8.h"

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

const int32_t MESH_OBS_ANCHOR_BACK[MESH_OBS_ANCHORS] = { 0, 1, 6, 30, 144 };

/* ── static tokens ──────────────────────────────────────────────────── */

static const char *const k_stage_tok[MESH_STAGE_NUM] = {
    [MESH_STAGE_NONE]               = "none",
    [MESH_STAGE_DESCRIPTOR]         = "descriptor",
    [MESH_STAGE_RENDEZVOUS]         = "rendezvous",
    [MESH_STAGE_CIRCUIT]            = "circuit",
    [MESH_STAGE_LISTEN]             = "listen",
    [MESH_STAGE_READY]              = "ready",
    [MESH_STAGE_DIALED]             = "dialed",
    [MESH_STAGE_VERSION_SENT]       = "version_sent",
    [MESH_STAGE_VERSION_RECVD]      = "version_received",
    [MESH_STAGE_VERACK]             = "verack",
    [MESH_STAGE_HANDSHAKE_COMPLETE] = "handshake_complete",
    [MESH_STAGE_SERVING]            = "serving",
};

static const char *const k_outcome_tok[MESH_OBS_OUTCOME_NUM] = {
    [MESH_OBS_NOT_PROBED] = "not_probed",
    [MESH_OBS_CONFIRMED]  = "confirmed",
    [MESH_OBS_REFUSED]    = "refused",
    [MESH_OBS_DEADLINE]   = "deadline_expired",
};

const char *mesh_obs_stage_name(enum mesh_obs_stage s)
{
    if (s < 0 || s >= MESH_STAGE_NUM)
        return "none";
    return k_stage_tok[s];
}

const char *mesh_obs_outcome_name(enum mesh_obs_outcome o)
{
    if (o < 0 || o >= MESH_OBS_OUTCOME_NUM)
        return "not_probed";
    return k_outcome_tok[o];
}

/* Index of `name` in one static token table, or -1 when it is absent. Both
 * *_from_name() readers share this scan; only the table, its length and the
 * enum they return differ. */
static int mo_find_token(const char *name, const char *const *toks, int n)
{
    for (int i = 0; i < n; i++) {
        if (strcmp(name, toks[i]) == 0)
            return i;
    }
    return -1;   // raw-return-ok:token-miss-is-lookup-result
}

bool mesh_obs_stage_from_name(const char *name, enum mesh_obs_stage *out)
{
    int idx;
    if (!name || !out)
        return false;
    idx = mo_find_token(name, k_stage_tok, MESH_STAGE_NUM);
    if (idx < 0)
        return false;
    *out = (enum mesh_obs_stage)idx;
    return true;
}

bool mesh_obs_outcome_from_name(const char *name, enum mesh_obs_outcome *out)
{
    int idx;
    if (!name || !out)
        return false;
    idx = mo_find_token(name, k_outcome_tok, MESH_OBS_OUTCOME_NUM);
    if (idx < 0)
        return false;
    *out = (enum mesh_obs_outcome)idx;
    return true;
}

/* ── build-target tokens ────────────────────────────────────────────────
 *
 * Compile-time only. A runtime uname() would answer a different question
 * ("what is this process sitting on"), and on a cross-built or emulated
 * host the two answers differ — which is exactly when a reader most needs
 * to know what the BINARY was built for. An unnamed target reports
 * "unknown" rather than "": "" is reserved for an emitter that said
 * nothing at all, and the two must stay distinguishable. */
const char *mesh_obs_platform_os(void)
{
#if defined(__APPLE__)
    return "macos";
#elif defined(_WIN32)
    return "windows";
#elif defined(__linux__)
    return "linux";
#else
    return "unknown";
#endif
}

const char *mesh_obs_platform_arch(void)
{
#if defined(__aarch64__) || defined(_M_ARM64)
    return "arm64";
#elif defined(__x86_64__) || defined(_M_X64)
    return "x86_64";
#else
    return "unknown";
#endif
}

bool mesh_obs_platform_token_ok(const char *tok)
{
    if (!tok)
        return false;
    size_t n = strnlen(tok, MESH_OBS_PLATFORM_MAX);
    if (n >= MESH_OBS_PLATFORM_MAX)
        return false;               /* unterminated within the bound */
    for (size_t i = 0; i < n; i++) {
        char c = tok[i];
        bool lower = (c >= 'a' && c <= 'z');
        bool digit = (c >= '0' && c <= '9');
        if (!lower && !digit && c != '_')
            return false;
    }
    return true;                    /* n == 0 is valid: "said nothing" */
}

/* ── emit ───────────────────────────────────────────────────────────── */

static bool push_bounded_string(struct json_value *obj, const char *key,
                                const char *s, size_t cap)
{
    size_t len = strnlen(s, cap);
    return len < cap && zutf8_validate_n(s, len) &&
        json_push_kv_str(obj, key, s);
}

/* Both kinds of rows contain only scalars in a fixed field order. Compare
 * identity first and break ties on published values, including duplicate
 * connections. Equal rows have identical wire representations. */
static int compare_scalar(const struct json_value *a, const struct json_value *b)
{
    if (a->type != b->type)
        return a->type < b->type ? -1 : 1;
    switch (a->type) {
    case JSON_STR:
        return strcmp(a->val.s, b->val.s);
    case JSON_INT:
        return (a->val.i > b->val.i) - (a->val.i < b->val.i);
    case JSON_BOOL:
        return (int)a->val.b - (int)b->val.b;
    default:
        return 0;
    }
}

static int compare_rows(const void *av, const void *bv)
{
    const struct json_value *a = av;
    const struct json_value *b = bv;
    for (size_t i = 0; i < a->num_children; i++) {
        int cmp = compare_scalar(&a->children[i], &b->children[i]);
        if (cmp)
            return cmp;
    }
    return 0;
}

static void sort_rows(struct json_value *arr)
{
    if (arr->num_children > 1)
        qsort(arr->children, arr->num_children, sizeof(*arr->children),
              compare_rows);
}

static bool push_anchor(struct json_value *arr, const struct mesh_obs_anchor *s,
                        int32_t back)
{
    struct json_value a = {0};
    json_set_object(&a);
    bool ok = json_push_kv_int(&a, "back", back) &&
        json_push_kv_int(&a, "height", s->height) &&
        push_bounded_string(&a, "hash", s->hash_hex, sizeof(s->hash_hex)) &&
        json_push_kv_bool(&a, "present", s->present) &&
        json_push_back(arr, &a);
    json_free(&a);
    return ok;
}

static bool push_anchors(struct json_value *self, const struct mesh_obs_self *s)
{
    struct json_value arr = {0};
    json_set_array(&arr);
    bool ok = true;
    for (int i = 0; i < MESH_OBS_ANCHORS && ok; i++)
        ok = push_anchor(&arr, &s->anchors[i], MESH_OBS_ANCHOR_BACK[i]);
    ok = ok && json_push_kv(self, "anchors", &arr);
    json_free(&arr);
    return ok;
}

enum { MO_CPU_IDLE_MAX = 1000 };

static bool cpu_idle_valid(const struct mesh_obs_self *s)
{
    return s->cpu_idle_known && s->cpu_idle_milli >= 0 &&
        s->cpu_idle_milli <= MO_CPU_IDLE_MAX;
}

static bool memory_available_valid(const struct mesh_obs_self *s)
{
    return s->memory_available_known && s->memory_available_bytes >= 0 &&
        (s->ram_bytes <= 0 || s->memory_available_bytes <= s->ram_bytes);
}

static bool push_utilization(struct json_value *obj,
                             const struct mesh_obs_self *s, bool usable)
{
    return json_push_kv_int_or_null(obj, "cpu_idle_milli",
                                   usable && cpu_idle_valid(s), s->cpu_idle_milli) &&
        json_push_kv_int_or_null(obj, "memory_available_bytes",
                                usable && memory_available_valid(s),
                                s->memory_available_bytes);
}

static bool push_capability(struct json_value *self, const struct mesh_obs_self *s)
{
    struct json_value c = {0};
    json_set_object(&c);
    bool ok = json_push_kv_int(&c, "cores", s->cores) &&
        json_push_kv_int(&c, "ram_bytes", s->ram_bytes) &&
        json_push_kv_bool(&c, "rotational_known", s->rotational_known) &&
        json_push_kv_bool(&c, "rotational", s->rotational) &&
        json_push_kv_int(&c, "fsync_us", s->fsync_us) &&
        json_push_kv_int(&c, "pread_us", s->pread_us) &&
        push_bounded_string(&c, "hw_fingerprint", s->hw_fingerprint,
                            sizeof(s->hw_fingerprint)) &&
        push_utilization(&c, s, true) &&
        json_push_kv(self, "capability", &c);
    json_free(&c);
    return ok;
}

static bool push_self_chain(struct json_value *o, const struct mesh_obs_self *s)
{
    return json_push_kv_int(o, "tip_height", s->tip_height) &&
        push_bounded_string(o, "tip_hash_hex", s->tip_hash_hex,
                            sizeof(s->tip_hash_hex)) &&
        push_bounded_string(o, "tip_chainwork_hex", s->tip_chainwork_hex,
                            sizeof(s->tip_chainwork_hex)) &&
        json_push_kv_int(o, "tip_time_unix", s->tip_time_unix) &&
        push_anchors(o, s) &&
        json_push_kv_int(o, "provable_tip", s->provable_tip) &&
        json_push_kv_bool(o, "provable_tip_published", s->provable_tip_published) &&
        json_push_kv_int(o, "reducer_floor", s->reducer_floor) &&
        json_push_kv_int(o, "implied_hashrate_ratio_milli",
                         s->implied_hashrate_ratio_milli) &&
        json_push_kv_int(o, "arrival_window_blocks", s->arrival_window_blocks);
}

static bool push_self_sample(struct json_value *o, const struct mesh_obs_self *s)
{
    return json_push_kv_str(o, "listen_stage", mesh_obs_stage_name(s->listen_stage)) &&
        json_push_kv_bool(o, "tor_requested", s->tor_requested) &&
        json_push_kv_bool(o, "tor_stub_build", s->tor_stub_build) &&
        push_capability(o, s) &&
        json_push_kv_int(o, "sampled_unix", s->sampled_unix) &&
        json_push_kv_int(o, "sampled_monotonic_us", s->sampled_monotonic_us) &&
        json_push_kv_int(o, "sample_elapsed_us", s->sample_elapsed_us) &&
        json_push_kv_bool(o, "lock_contended", s->lock_contended) &&
        push_bounded_string(o, "unavailable_reason", s->unavailable_reason,
                            sizeof(s->unavailable_reason));
}

static bool push_self(struct json_value *root, const struct mesh_obs_self *s)
{
    struct json_value o = {0};
    json_set_object(&o);
    bool ok = push_bounded_string(&o, "onion", s->onion, sizeof(s->onion)) &&
        push_bounded_string(&o, "source_id", s->source_id, sizeof(s->source_id)) &&
        push_bounded_string(&o, "os", s->os, sizeof(s->os)) &&
        push_bounded_string(&o, "arch", s->arch, sizeof(s->arch)) &&
        push_self_chain(&o, s) &&
        push_self_sample(&o, s) &&
        json_push_kv(root, "self", &o);
    json_free(&o);
    return ok;
}

static bool push_edge_sample(struct json_value *o, const struct mesh_obs_edge *e)
{
    return json_push_kv_int(o, "stage_elapsed_us", e->stage_elapsed_us) &&
        json_push_kv_int(o, "deadline_us", e->deadline_us) &&
        json_push_kv_int(o, "last_recv_age_us", e->last_recv_age_us) &&
        json_push_kv_int(o, "last_send_age_us", e->last_send_age_us) &&
        json_push_kv_int(o, "connected_age_us", e->connected_age_us) &&
        json_push_kv_int(o, "min_ping_us", e->min_ping_us) &&
        json_push_kv_int(o, "claimed_height", e->claimed_height) &&
        push_bounded_string(o, "claimed_tip_hash_hex", e->claimed_tip_hash_hex,
                            sizeof(e->claimed_tip_hash_hex)) &&
        json_push_kv_int(o, "claim_age_us", e->claim_age_us) &&
        json_push_kv_bool(o, "claim_verified_locally", e->claim_verified_locally) &&
        json_push_kv_str(o, "header_service", mesh_obs_outcome_name(e->header_service));
}

static bool push_edge(struct json_value *arr, const struct mesh_obs_edge *e)
{
    struct json_value o = {0};
    json_set_object(&o);
    bool ok = push_bounded_string(&o, "peer_key_hex", e->peer_key_hex,
                                  sizeof(e->peer_key_hex)) &&
        push_bounded_string(&o, "peer_onion", e->peer_onion, sizeof(e->peer_onion)) &&
        json_push_kv_bool(&o, "inbound", e->inbound) &&
        json_push_kv_str(&o, "transport", mesh_obs_outcome_name(e->transport)) &&
        json_push_kv_str(&o, "stage", mesh_obs_stage_name(e->stage)) &&
        push_edge_sample(&o, e) &&
        json_push_back(arr, &o);
    json_free(&o);
    return ok;
}

static bool push_edges(struct json_value *doc, const struct mesh_observation *rec,
                       int n)
{
    struct json_value edges = {0};
    json_set_array(&edges);
    bool ok = true;
    for (int i = 0; i < n && ok; i++)
        ok = push_edge(&edges, &rec->edges[i]);
    if (ok) {
        sort_rows(&edges);
        ok = json_push_kv(doc, "edges", &edges);
    }
    json_free(&edges);
    return ok;
}

static bool push_coverage(struct json_value *doc,
                          const struct mesh_observation *rec, int n)
{
    struct json_value cov = {0};
    json_set_object(&cov);
    bool ok = json_push_kv_int(&cov, "edge_count", n) &&
        json_push_kv_int(&cov, "edges_truncated", rec->edges_truncated) &&
        json_push_kv_int(&cov, "rows_unreadable", rec->rows_unreadable) &&
        json_push_kv(doc, "coverage", &cov);
    json_free(&cov);
    return ok;
}

static bool finish_document(struct json_value *out, struct json_value *doc,
                            bool ok)
{
    if (!ok || json_write(doc, NULL, 0) > MESH_OBS_DOC_MAX) {
        json_free(doc);
        return false;
    }
    json_free(out);
    *out = *doc;
    return true;
}

bool mesh_observation_emit_json(const struct mesh_observation *rec,
                                struct json_value *out)
{
    if (!rec || !out || rec->edge_count < 0 ||
        rec->edge_count > MESH_OBS_EDGES_MAX)
        return false;

    int n = rec->edge_count;
    struct json_value doc = {0};
    json_set_object(&doc);
    bool ok = json_push_kv_str(&doc, "schema", MESH_OBS_SCHEMA) &&
        push_self(&doc, &rec->self) &&
        push_edges(&doc, rec, n) &&
        push_coverage(&doc, rec, n);
    return finish_document(out, &doc, ok);
}

static const char *freshness_name(enum mesh_obs_freshness freshness)
{
    switch (freshness) {
    case MESH_OBS_FRESHNESS_FRESH: return "fresh";
    case MESH_OBS_FRESHNESS_STALE: return "stale";
    case MESH_OBS_FRESHNESS_FUTURE: return "future_skew";
    case MESH_OBS_FRESHNESS_UNKNOWN_TIME: return "unknown_time";
    case MESH_OBS_FRESHNESS_UNAVAILABLE: return "unavailable";
    }
    return "unavailable";
}

static bool compute_metrics_complete(const struct mesh_obs_self *s)
{
    return s->cores > 0 && s->ram_bytes > 0 && s->arch[0] &&
        mesh_obs_platform_token_ok(s->arch) && cpu_idle_valid(s) &&
        memory_available_valid(s);
}

static bool push_compute_metrics(struct json_value *row,
                                 const struct mesh_obs_self *s,
                                 enum mesh_obs_freshness freshness)
{
    bool available = freshness == MESH_OBS_FRESHNESS_FRESH &&
        compute_metrics_complete(s);
    return json_push_kv_str(row, "freshness", freshness_name(freshness)) &&
        json_push_kv_bool(row, "stale", freshness == MESH_OBS_FRESHNESS_STALE) &&
        json_push_kv_bool(row, "compute_metrics_available", available) &&
        json_push_kv_int_or_null(row, "cores", available, s->cores) &&
        json_push_kv_int_or_null(row, "ram_bytes", available, s->ram_bytes) &&
        push_utilization(row, s, available);
}

bool mesh_observation_append_slot_json(struct json_value *records,
    const struct mesh_obs_slot *slot, enum mesh_obs_freshness freshness)
{
    const struct mesh_obs_self *s = &slot->rec.self;
    struct json_value row = {0};
    json_set_object(&row);
    bool ok = push_bounded_string(&row, "onion", slot->onion, sizeof(slot->onion)) &&
        json_push_kv_str(&row, "fetch", mesh_obs_outcome_name(slot->fetch)) &&
        json_push_kv_int(&row, "elapsed_us", slot->elapsed_us) &&
        json_push_kv_int(&row, "deadline_us", slot->deadline_us) &&
        json_push_kv_int(&row, "fetched_unix", slot->fetched_unix) &&
        json_push_kv_bool(&row, "parsed", slot->parsed) &&
        push_bounded_string(&row, "refusal", slot->refusal, sizeof(slot->refusal)) &&
        json_push_kv_int(&row, "record_sampled_unix", s->sampled_unix) &&
        push_bounded_string(&row, "record_os", s->os, sizeof(s->os)) &&
        push_bounded_string(&row, "record_arch", s->arch, sizeof(s->arch)) &&
        push_compute_metrics(&row, s, freshness) &&
        json_push_back(records, &row);
    json_free(&row);
    return ok;
}

bool mesh_observation_compose_compute_json(const struct mesh_obs_slot *slots,
    size_t n, int64_t freshness_secs, int64_t now_unix, struct json_value *out)
{
    if (!out || n > MESH_OBS_SLOTS_MAX + 1 || (n && !slots))
        return false;
    if (freshness_secs <= 0)
        freshness_secs = MESH_OBS_FRESHNESS_SECS_DEFAULT;

    struct json_value records = {0};
    json_set_array(&records);
    bool ok = true;
    for (size_t i = 0; i < n && ok; i++) {
        enum mesh_obs_freshness freshness =
            mesh_observation_freshness(&slots[i], freshness_secs, now_unix);
        ok = mesh_observation_append_slot_json(&records, &slots[i], freshness);
    }

    struct json_value doc = {0};
    json_set_object(&doc);
    if (ok) {
        sort_rows(&records);
        ok = json_push_kv_int(&doc, "evaluated_unix", now_unix) &&
            json_push_kv_int(&doc, "freshness_secs", freshness_secs) &&
            json_push_kv(&doc, "records", &records);
    }
    json_free(&records);
    return finish_document(out, &doc, ok);
}

/* ── parse (UNTRUSTED input) ────────────────────────────────────────── */

struct mo_parse_ctx {
    const char *reason;   /* static token; NULL while nothing has refused */
};

static bool mo_refuse(struct mo_parse_ctx *c, const char *token)
{
    if (!c->reason)
        c->reason = token;
    return false;
}

/* Do not let a duplicate member hide the value used by another reader. */
static bool mo_unique_field(struct mo_parse_ctx *c,
                            const struct json_value *obj, const char *key)
{
    bool seen = false;
    for (size_t i = 0; i < obj->num_children; i++) {
        if (strcmp(obj->keys[i], key) != 0)
            continue;
        if (seen)
            return mo_refuse(c, "duplicate_field");
        seen = true;
    }
    return true;
}

static bool mo_hex_n(const char *s, size_t want)
{
    if (!s)
        return false;
    size_t i = 0;
    for (; i < want; i++) {
        char ch = s[i];
        bool d = (ch >= '0' && ch <= '9');
        bool l = (ch >= 'a' && ch <= 'f');
        bool u = (ch >= 'A' && ch <= 'F');
        if (!d && !l && !u)
            return false;
    }
    return s[want] == '\0';
}

/* Copy an optional string field. Absent is fine (empty result); a wrong
 * type or an over-long value is a NAMED refusal, never a truncation. */
static bool mo_take_str(struct mo_parse_ctx *c, const struct json_value *obj,
                        const char *key, char *dst, size_t cap)
{
    dst[0] = '\0';
    const struct json_value *v = json_get(obj, key);
    if (!v || v->type == JSON_NULL)
        return true;
    if (v->type != JSON_STR)
        return mo_refuse(c, "bad_field_type");
    const char *s = json_get_str(v);
    if (!s)
        return true;
    size_t len = strnlen(s, cap);
    if (len >= cap)
        return mo_refuse(c, "string_too_long");
    memcpy(dst, s, len + 1);
    return true;
}

/* A build-target token. Unlike a stage or an outcome, the value is NOT
 * checked against a closed set this build knows: an emitter running an OS
 * this build has never heard of is carried through verbatim, because
 * refusing it would drop the first node of every new platform — the exact
 * blindness this field exists to remove. Only a MALFORMED token is
 * refused: an over-long one as "string_too_long" by the shared reader
 * above, and a bad charset under its own "bad_platform_token" so the two
 * are never conflated in a refusal tally. */
static bool mo_take_platform(struct mo_parse_ctx *c,
                             const struct json_value *obj, const char *key,
                             char *dst)
{
    if (!mo_take_str(c, obj, key, dst, MESH_OBS_PLATFORM_MAX))
        return false;   // raw-return-ok:refusal-named-in-reason-out
    if (!mesh_obs_platform_token_ok(dst)) {
        dst[0] = '\0';
        return mo_refuse(c, "bad_platform_token");
    }
    return true;
}

/* An optional hash field: empty is "unknown"; anything present must be a
 * well-formed 64-hex string. */
static bool mo_take_hash(struct mo_parse_ctx *c, const struct json_value *obj,
                         const char *key, char *dst)
{
    if (!mo_take_str(c, obj, key, dst, MESH_OBS_HEXHASH))
        return false;   // raw-return-ok:refusal-named-in-reason-out
    if (dst[0] && !mo_hex_n(dst, 64))
        return mo_refuse(c, "bad_hash_hex");
    return true;
}

/* `below` is the static token reported when the value undershoots the
 * floor, so a bad height and a bad latency never share one refusal name. */
static bool mo_take_int(struct mo_parse_ctx *c, const struct json_value *obj,
                        const char *key, int64_t floor_value,
                        const char *below, int64_t *dst)
{
    *dst = 0;
    const struct json_value *v = json_get(obj, key);
    if (!v || v->type == JSON_NULL)
        return true;
    if (v->type != JSON_INT)
        return mo_refuse(c, "bad_field_type");
    int64_t got = json_get_int(v);
    if (got < floor_value)
        return mo_refuse(c, below);
    *dst = got;
    return true;
}

static bool mo_take_bool(struct mo_parse_ctx *c, const struct json_value *obj,
                         const char *key, bool *dst)
{
    *dst = false;
    const struct json_value *v = json_get(obj, key);
    if (!v || v->type == JSON_NULL)
        return true;
    if (v->type != JSON_BOOL)
        return mo_refuse(c, "bad_field_type");
    *dst = json_get_bool(v);
    return true;
}

/* Reads an optional token field and maps it through one static table. *idx
 * is the table index, or -1 when the field is absent or empty. An unknown
 * token is refused under the `unknown` name. */
static bool mo_take_token_index(struct mo_parse_ctx *c,
                                const struct json_value *obj, const char *key,
                                const char *const *toks, int n,
                                const char *unknown, int *idx)
{
    char tok[32];
    *idx = -1;
    if (!mo_take_str(c, obj, key, tok, sizeof(tok)))
        return false;   // raw-return-ok:refusal-named-in-reason-out
    if (!tok[0])
        return true;
    *idx = mo_find_token(tok, toks, n);
    if (*idx < 0)
        return mo_refuse(c, unknown);
    return true;
}

static bool mo_take_stage(struct mo_parse_ctx *c, const struct json_value *obj,
                          const char *key, enum mesh_obs_stage *dst)
{
    int idx;
    *dst = MESH_STAGE_NONE;
    if (!mo_take_token_index(c, obj, key, k_stage_tok, MESH_STAGE_NUM,
                             "unknown_stage_token", &idx))
        return false;   // raw-return-ok:refusal-named-in-reason-out
    if (idx >= 0)
        *dst = (enum mesh_obs_stage)idx;
    return true;
}

static bool mo_take_outcome(struct mo_parse_ctx *c,
                            const struct json_value *obj, const char *key,
                            enum mesh_obs_outcome *dst)
{
    int idx;
    *dst = MESH_OBS_NOT_PROBED;
    if (!mo_take_token_index(c, obj, key, k_outcome_tok, MESH_OBS_OUTCOME_NUM,
                             "unknown_outcome_token", &idx))
        return false;   // raw-return-ok:refusal-named-in-reason-out
    if (idx >= 0)
        *dst = (enum mesh_obs_outcome)idx;
    return true;
}

/* An array field, read as a whole. Absent is fine: *arr stays NULL and the
 * caller has nothing to read. A wrong type, or more rows than `max`, is a
 * NAMED refusal, never a clipped read. */
static bool mo_open_array(struct mo_parse_ctx *c, const struct json_value *obj,
                          const char *key, size_t max, const char *not_array,
                          const char *overflow, const struct json_value **arr,
                          size_t *n)
{
    *arr = NULL;
    *n = 0;
    const struct json_value *v = json_get(obj, key);
    if (!v || v->type == JSON_NULL)
        return true;
    if (v->type != JSON_ARR)
        return mo_refuse(c, not_array);
    *n = json_size(v);
    if (*n > max)
        return mo_refuse(c, overflow);
    *arr = v;
    return true;
}

/* One row of an array: it must be an object, or the row is refused. */
static bool mo_take_row(struct mo_parse_ctx *c, const struct json_value *arr,
                        size_t i, const struct json_value **row)
{
    *row = json_at(arr, i);
    if (!*row || (*row)->type != JSON_OBJ)
        return mo_refuse(c, "bad_field_type");
    return true;
}

static bool mo_parse_anchor(struct mo_parse_ctx *c,
                            const struct json_value *a,
                            struct mesh_obs_self *dst)
{
    int64_t back = 0;
    if (!mo_take_int(c, a, "back", 0, "negative_value", &back))
        return false;   // raw-return-ok:refusal-named-in-reason-out
    int slot = -1;
    for (int r = 0; r < MESH_OBS_ANCHORS; r++)
        if (MESH_OBS_ANCHOR_BACK[r] == (int32_t)back)
            slot = r;
    if (slot < 0)
        return mo_refuse(c, "unknown_anchor_rung");
    int64_t h = 0;
    if (!mo_take_int(c, a, "height", 0, "negative_height", &h))
        return false;   // raw-return-ok:refusal-named-in-reason-out
    if (!mo_take_hash(c, a, "hash", dst->anchors[slot].hash_hex))
        return false;   // raw-return-ok:refusal-named-in-reason-out
    if (!mo_take_bool(c, a, "present", &dst->anchors[slot].present))
        return false;   // raw-return-ok:refusal-named-in-reason-out
    dst->anchors[slot].height = h;
    /* A rung is only usable when it actually carries a hash — a
     * present flag with no hash is dropped, never guessed at. */
    if (!dst->anchors[slot].hash_hex[0])
        dst->anchors[slot].present = false;
    return true;
}

static bool mo_parse_anchors(struct mo_parse_ctx *c,
                             const struct json_value *self,
                             struct mesh_obs_self *dst)
{
    const struct json_value *arr = NULL;
    size_t n = 0;
    if (!mo_open_array(c, self, "anchors", (size_t)MESH_OBS_ANCHORS,
                       "anchors_not_an_array", "anchors_overflow", &arr, &n))
        return false;   // raw-return-ok:refusal-named-in-reason-out
    if (!arr)
        return true;
    for (size_t i = 0; i < n; i++) {
        const struct json_value *a = NULL;
        if (!mo_take_row(c, arr, i, &a))
            return false;   // raw-return-ok:refusal-named-in-reason-out
        if (!mo_parse_anchor(c, a, dst))
            return false;   // raw-return-ok:refusal-named-in-reason-out
    }
    return true;
}

/* Edge identity: who the peer is and which stage each probe reached. */
static bool mo_parse_edge_id(struct mo_parse_ctx *c,
                             const struct json_value *e,
                             struct mesh_obs_edge *d)
{
    if (!mo_take_str(c, e, "peer_key_hex", d->peer_key_hex,
                     sizeof(d->peer_key_hex)))
        return false;   // raw-return-ok:refusal-named-in-reason-out
    if (d->peer_key_hex[0] &&
        !mo_hex_n(d->peer_key_hex, NET_SERVICE_KEY_SIZE * 2))
        return mo_refuse(c, "bad_key_hex");
    if (!mo_take_str(c, e, "peer_onion", d->peer_onion,
                     sizeof(d->peer_onion)))
        return false;   // raw-return-ok:refusal-named-in-reason-out
    if (!mo_take_bool(c, e, "inbound", &d->inbound))
        return false;   // raw-return-ok:refusal-named-in-reason-out
    if (!mo_take_outcome(c, e, "transport", &d->transport))
        return false;   // raw-return-ok:refusal-named-in-reason-out
    if (!mo_take_stage(c, e, "stage", &d->stage))
        return false;   // raw-return-ok:refusal-named-in-reason-out
    return true;
}

/* Edge timing: every elapsed value, each floored at -1 (never measured). */
static bool mo_parse_edge_timing(struct mo_parse_ctx *c,
                                 const struct json_value *e,
                                 struct mesh_obs_edge *d)
{
    if (!mo_take_int(c, e, "stage_elapsed_us", -1, "value_below_floor",
                     &d->stage_elapsed_us))
        return false;   // raw-return-ok:refusal-named-in-reason-out
    if (!mo_take_int(c, e, "deadline_us", -1, "value_below_floor",
                     &d->deadline_us))
        return false;   // raw-return-ok:refusal-named-in-reason-out
    if (!mo_take_int(c, e, "last_recv_age_us", -1, "value_below_floor",
                     &d->last_recv_age_us))
        return false;   // raw-return-ok:refusal-named-in-reason-out
    if (!mo_take_int(c, e, "last_send_age_us", -1, "value_below_floor",
                     &d->last_send_age_us))
        return false;   // raw-return-ok:refusal-named-in-reason-out
    if (!mo_take_int(c, e, "connected_age_us", -1, "value_below_floor",
                     &d->connected_age_us))
        return false;   // raw-return-ok:refusal-named-in-reason-out
    if (!mo_take_int(c, e, "min_ping_us", -1, "value_below_floor",
                     &d->min_ping_us))
        return false;   // raw-return-ok:refusal-named-in-reason-out
    return true;
}

/* Edge claim: what the peer says its tip is, and whether we verified it. */
static bool mo_parse_edge_claim(struct mo_parse_ctx *c,
                                const struct json_value *e,
                                struct mesh_obs_edge *d)
{
    /* -1 is "the peer told me nothing"; anything below that is a
     * malformed claim. */
    if (!mo_take_int(c, e, "claimed_height", -1, "negative_height",
                     &d->claimed_height))
        return false;   // raw-return-ok:refusal-named-in-reason-out
    if (!mo_take_hash(c, e, "claimed_tip_hash_hex",
                      d->claimed_tip_hash_hex))
        return false;   // raw-return-ok:refusal-named-in-reason-out
    if (!mo_take_int(c, e, "claim_age_us", -1, "value_below_floor",
                     &d->claim_age_us))
        return false;   // raw-return-ok:refusal-named-in-reason-out
    if (!mo_take_bool(c, e, "claim_verified_locally",
                      &d->claim_verified_locally))
        return false;   // raw-return-ok:refusal-named-in-reason-out
    if (!mo_take_outcome(c, e, "header_service", &d->header_service))
        return false;   // raw-return-ok:refusal-named-in-reason-out
    return true;
}

static bool mo_parse_edges(struct mo_parse_ctx *c,
                           const struct json_value *root,
                           struct mesh_observation *dst)
{
    const struct json_value *arr = NULL;
    size_t n = 0;
    /* A document declaring more edges than connman can even hold is
     * refused BY NAME rather than silently clipped. */
    if (!mo_open_array(c, root, "edges", (size_t)MESH_OBS_EDGES_MAX,
                       "edges_not_an_array", "edges_overflow", &arr, &n))
        return false;   // raw-return-ok:refusal-named-in-reason-out
    if (!arr)
        return true;
    for (size_t i = 0; i < n; i++) {
        const struct json_value *e = NULL;
        if (!mo_take_row(c, arr, i, &e))
            return false;   // raw-return-ok:refusal-named-in-reason-out
        struct mesh_obs_edge *d = &dst->edges[i];
        if (!mo_parse_edge_id(c, e, d))
            return false;   // raw-return-ok:refusal-named-in-reason-out
        if (!mo_parse_edge_timing(c, e, d))
            return false;   // raw-return-ok:refusal-named-in-reason-out
        if (!mo_parse_edge_claim(c, e, d))
            return false;   // raw-return-ok:refusal-named-in-reason-out
    }
    dst->edge_count = (int32_t)n;
    return true;
}

/* Self, in three groups read in the order the emitter wrote them. */
static bool mo_parse_self_head(struct mo_parse_ctx *c,
                               const struct json_value *self,
                               struct mesh_obs_self *dst)
{
    if (!mo_take_str(c, self, "onion", dst->onion, sizeof(dst->onion)))
        return false;   // raw-return-ok:refusal-named-in-reason-out
    if (!mo_take_str(c, self, "source_id", dst->source_id,
                     sizeof(dst->source_id)))
        return false;   // raw-return-ok:refusal-named-in-reason-out
    if (!mo_take_platform(c, self, "os", dst->os))
        return false;   // raw-return-ok:refusal-named-in-reason-out
    if (!mo_unique_field(c, self, "arch") ||
        !mo_take_platform(c, self, "arch", dst->arch))
        return false;   // raw-return-ok:refusal-named-in-reason-out
    if (!mo_take_int(c, self, "tip_height", 0, "negative_height",
                     &dst->tip_height))
        return false;   // raw-return-ok:refusal-named-in-reason-out
    if (!mo_take_hash(c, self, "tip_hash_hex", dst->tip_hash_hex))
        return false;   // raw-return-ok:refusal-named-in-reason-out
    if (!mo_take_hash(c, self, "tip_chainwork_hex", dst->tip_chainwork_hex))
        return false;   // raw-return-ok:refusal-named-in-reason-out
    if (!mo_take_int(c, self, "tip_time_unix", 0, "negative_value",
                     &dst->tip_time_unix))
        return false;   // raw-return-ok:refusal-named-in-reason-out
    return true;
}

static bool mo_parse_self_chain(struct mo_parse_ctx *c,
                                const struct json_value *self,
                                struct mesh_obs_self *dst)
{
    int64_t tmp = 0;
    if (!mo_parse_anchors(c, self, dst))
        return false;   // raw-return-ok:refusal-named-in-reason-out
    if (!mo_take_int(c, self, "provable_tip", 0, "negative_height", &tmp))
        return false;   // raw-return-ok:refusal-named-in-reason-out
    dst->provable_tip = (int32_t)tmp;
    if (!mo_take_bool(c, self, "provable_tip_published",
                      &dst->provable_tip_published))
        return false;   // raw-return-ok:refusal-named-in-reason-out
    if (!mo_take_int(c, self, "reducer_floor", 0, "negative_height", &tmp))
        return false;   // raw-return-ok:refusal-named-in-reason-out
    dst->reducer_floor = (int32_t)tmp;
    if (!mo_take_int(c, self, "implied_hashrate_ratio_milli", -1,
                     "value_below_floor",
                     &dst->implied_hashrate_ratio_milli))
        return false;   // raw-return-ok:refusal-named-in-reason-out
    if (!mo_take_int(c, self, "arrival_window_blocks", 0, "negative_value",
                     &tmp))
        return false;   // raw-return-ok:refusal-named-in-reason-out
    dst->arrival_window_blocks = (int32_t)tmp;
    if (!mo_take_stage(c, self, "listen_stage", &dst->listen_stage))
        return false;   // raw-return-ok:refusal-named-in-reason-out
    if (!mo_take_bool(c, self, "tor_requested", &dst->tor_requested))
        return false;   // raw-return-ok:refusal-named-in-reason-out
    if (!mo_take_bool(c, self, "tor_stub_build", &dst->tor_stub_build))
        return false;   // raw-return-ok:refusal-named-in-reason-out
    return true;
}

static bool mo_take_utilization(struct mo_parse_ctx *c,
                                const struct json_value *cap, const char *key,
                                int64_t max, bool *known, int64_t *out)
{
    if (!mo_unique_field(c, cap, key))
        return false;   // raw-return-ok:refusal-named-in-reason-out
    const struct json_value *v = json_get(cap, key);
    if (!v || v->type == JSON_NULL)
        return true;
    if (v->type != JSON_INT)
        return mo_refuse(c, "bad_field_type");
    int64_t value = json_get_int(v);
    if (value < 0 || value > max)
        return mo_refuse(c, "integer_out_of_range");
    *known = true;
    *out = value;
    return true;
}

static bool mo_parse_utilization(struct mo_parse_ctx *c,
                                 const struct json_value *cap,
                                 struct mesh_obs_self *dst)
{
    return mo_take_utilization(c, cap, "cpu_idle_milli", MO_CPU_IDLE_MAX,
                               &dst->cpu_idle_known, &dst->cpu_idle_milli) &&
        mo_take_utilization(c, cap, "memory_available_bytes",
                            dst->ram_bytes > 0 ? dst->ram_bytes : INT64_MAX,
                            &dst->memory_available_known,
                            &dst->memory_available_bytes);
}

static bool mo_parse_capability(struct mo_parse_ctx *c,
                                const struct json_value *self,
                                struct mesh_obs_self *dst)
{
    int64_t tmp = 0;
    if (!mo_unique_field(c, self, "capability"))
        return false;   // raw-return-ok:refusal-named-in-reason-out
    const struct json_value *cap = json_get(self, "capability");
    if (cap && cap->type != JSON_NULL) {
        if (cap->type != JSON_OBJ)
            return mo_refuse(c, "bad_field_type");
        if (!mo_unique_field(c, cap, "cores") ||
            !mo_take_int(c, cap, "cores", 0, "negative_value", &tmp))
            return false;   // raw-return-ok:refusal-named-in-reason-out
        if (tmp > INT32_MAX)
            return mo_refuse(c, "integer_out_of_range");
        dst->cores = (int32_t)tmp;
        if (!mo_unique_field(c, cap, "ram_bytes") ||
            !mo_take_int(c, cap, "ram_bytes", 0, "negative_value",
                         &dst->ram_bytes))
            return false;   // raw-return-ok:refusal-named-in-reason-out
        if (!mo_take_bool(c, cap, "rotational_known", &dst->rotational_known))
            return false;   // raw-return-ok:refusal-named-in-reason-out
        if (!mo_take_bool(c, cap, "rotational", &dst->rotational))
            return false;   // raw-return-ok:refusal-named-in-reason-out
        /* -1 is the honest "the probe never ran" value and MUST survive
         * as -1; rounding it to 0 would publish "instant". */
        if (!mo_take_int(c, cap, "fsync_us", -1, "value_below_floor",
                         &dst->fsync_us))
            return false;   // raw-return-ok:refusal-named-in-reason-out
        if (!mo_take_int(c, cap, "pread_us", -1, "value_below_floor",
                         &dst->pread_us))
            return false;   // raw-return-ok:refusal-named-in-reason-out
        if (!mo_take_str(c, cap, "hw_fingerprint", dst->hw_fingerprint,
                         sizeof(dst->hw_fingerprint)))
            return false;   // raw-return-ok:refusal-named-in-reason-out
        return mo_parse_utilization(c, cap, dst);
    }
    dst->fsync_us = -1;
    dst->pread_us = -1;
    return true;
}

static bool mo_parse_self_sample(struct mo_parse_ctx *c,
                                 const struct json_value *self,
                                 struct mesh_obs_self *dst)
{
    bool b = false;
    if (!mo_unique_field(c, self, "sampled_unix") ||
        !mo_take_int(c, self, "sampled_unix", 0, "negative_value",
                     &dst->sampled_unix))
        return false;   // raw-return-ok:refusal-named-in-reason-out
    if (!mo_take_int(c, self, "sampled_monotonic_us", 0, "negative_value",
                     &dst->sampled_monotonic_us))
        return false;   // raw-return-ok:refusal-named-in-reason-out
    if (!mo_take_int(c, self, "sample_elapsed_us", -1, "value_below_floor",
                     &dst->sample_elapsed_us))
        return false;   // raw-return-ok:refusal-named-in-reason-out
    if (!mo_take_bool(c, self, "lock_contended", &b))
        return false;   // raw-return-ok:refusal-named-in-reason-out
    dst->lock_contended = b;
    if (!mo_take_str(c, self, "unavailable_reason", dst->unavailable_reason,
                     sizeof(dst->unavailable_reason)))
        return false;   // raw-return-ok:refusal-named-in-reason-out
    return true;
}

static bool mo_parse_self(struct mo_parse_ctx *c, const struct json_value *root,
                          struct mesh_obs_self *dst)
{
    const struct json_value *self = json_get(root, "self");
    if (!self)
        return mo_refuse(c, "self_missing");
    if (self->type != JSON_OBJ)
        return mo_refuse(c, "self_not_an_object");

    memcpy(dst->schema, MESH_OBS_SCHEMA, sizeof(MESH_OBS_SCHEMA));
    if (!mo_parse_self_head(c, self, dst))
        return false;   // raw-return-ok:refusal-named-in-reason-out
    if (!mo_parse_self_chain(c, self, dst))
        return false;   // raw-return-ok:refusal-named-in-reason-out
    if (!mo_parse_capability(c, self, dst))
        return false;   // raw-return-ok:refusal-named-in-reason-out
    return mo_parse_self_sample(c, self, dst);
}

/* Coverage, read back. The emitter has always written this block (a truncated
 * or partly unreadable sample must never look like a complete one), but until
 * now nothing parsed it, so every field in it arrived at the reader as zero —
 * i.e. a peer that honestly reported dropping rows was read as having dropped
 * none. That is the exact failure this record type exists to prevent, so an
 * absent or malformed coverage block is REFUSED BY NAME rather than defaulted.
 *
 * Must run AFTER mo_parse_edges(), which sets dst->edge_count from the array
 * actually delivered. The claimed count is then cross-checked against it: a
 * document whose own coverage disagrees with its own edge list is making an
 * unverifiable claim about itself, and is refused. */
static bool mo_parse_coverage(struct mo_parse_ctx *c,
                              const struct json_value *root,
                              struct mesh_observation *dst)
{
    const struct json_value *cov = json_get(root, "coverage");
    if (!cov || cov->type != JSON_OBJ) {
        c->reason = "coverage_missing";
        return false;
    }

    int64_t claimed = 0, truncated = 0, unreadable = 0;
    if (!mo_take_int(c, cov, "edge_count", 0, "negative_value", &claimed))
        return false;   // raw-return-ok:refusal-named-in-reason-out
    if (!mo_take_int(c, cov, "edges_truncated", 0, "negative_value",
                     &truncated))
        return false;   // raw-return-ok:refusal-named-in-reason-out
    if (!mo_take_int(c, cov, "rows_unreadable", 0, "negative_value",
                     &unreadable))
        return false;   // raw-return-ok:refusal-named-in-reason-out

    if (claimed != (int64_t)dst->edge_count) {
        c->reason = "coverage_edge_count_mismatch";
        return false;
    }
    if (truncated > INT32_MAX || unreadable > INT32_MAX) {
        c->reason = "coverage_value_too_large";
        return false;
    }

    dst->edges_truncated = (int32_t)truncated;
    dst->rows_unreadable = (int32_t)unreadable;
    return true;
}

/* The document envelope: size, syntax, then the schema token. Every refusal
 * here frees the JSON arena before it returns; a document that opens is the
 * caller's to free. */
static bool mo_open_root(struct mo_parse_ctx *c, const char *body, size_t len,
                         struct json_value *root)
{
    if (!body || len == 0)
        return mo_refuse(c, "empty_body");
    if (len > MESH_OBS_DOC_MAX)
        return mo_refuse(c, "document_too_large");
    if (!zutf8_validate_n(body, len))
        return mo_refuse(c, "json_malformed");

    json_init(root);
    if (!json_read(root, body, len)) {
        json_free(root);
        return mo_refuse(c, "json_malformed");
    }
    if (root->type != JSON_OBJ) {
        json_free(root);
        return mo_refuse(c, "not_an_object");
    }

    const struct json_value *schema = json_get(root, "schema");
    if (!schema || schema->type != JSON_STR) {
        json_free(root);
        return mo_refuse(c, "schema_missing");
    }
    if (strcmp(json_get_str(schema), MESH_OBS_SCHEMA) != 0) {
        json_free(root);
        return mo_refuse(c, "schema_mismatch");
    }
    return true;
}

bool mesh_observation_parse_json(const char *body, size_t len,
                                 struct mesh_observation *out,
                                 char reason_out[MESH_OBS_REASON_MAX])
{
    struct mo_parse_ctx ctx = { .reason = NULL };
    if (reason_out)
        reason_out[0] = '\0';
    if (!out)
        return false;

    struct json_value root = {0};
    if (!mo_open_root(&ctx, body, len, &root))
        goto refuse;

    /* Build into a local so a refusal at ANY field leaves *out untouched.
     * The house JSON parser owns its own arena and it is released here; the
     * caller's struct is fixed-size and never grows. */
    struct mesh_observation staged;
    memset(&staged, 0, sizeof(staged));
    bool okay = mo_unique_field(&ctx, &root, "self") &&
                mo_parse_self(&ctx, &root, &staged.self) &&
                mo_parse_edges(&ctx, &root, &staged) &&
                mo_parse_coverage(&ctx, &root, &staged);
    json_free(&root);
    if (!okay) {
        if (!ctx.reason)
            ctx.reason = "malformed_record";
        goto refuse;
    }

    *out = staged;
    return true;

refuse:
    if (reason_out && ctx.reason) {
        size_t rl = strnlen(ctx.reason, MESH_OBS_REASON_MAX - 1);
        memcpy(reason_out, ctx.reason, rl);
        reason_out[rl] = '\0';
    }
    return false;
}
