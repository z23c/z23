/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * Telemetry ontology — the field-level meaning table plus its evaluator.
 *
 * Everything here is static const data and pure functions over it: no locks,
 * no I/O, no node state. That is the point. An operator debugging a node that
 * will not start is exactly the operator who most needs to know what
 * `pre_handshake_disconnects` counts and what 8-of-8 implies, and that
 * operator has no running node to ask.
 *
 * See util/telemetry_ontology.h for the contract and
 * util/telemetry_ontology.def for the data.
 */

#include "util/telemetry_ontology.h"

#include "json/json.h"
#include "util/log_macros.h"
#include "util/telemetry_field_table.h"

#include <stdio.h>
#include <string.h>

/* ── the tables ──────────────────────────────────────────────────────── */

#define TELEMETRY_FIELD(sub_, path_, unit_, rule_, operand_, thr_, sev_, \
                        means_, implies_, next_) \
    { .subsystem = (sub_), .path = (path_), .unit = (unit_), \
      .rule = (rule_), .operand = (operand_), .threshold = (thr_), \
      .severity = (sev_), .means = (means_), .implies = (implies_), \
      .next = (next_) },
#define TELEMETRY_ALIAS(...)
#define TELEMETRY_QUESTION(...)
/* ONE table, ONE lookup. The hand-written subsystem rows come first and keep
 * their order, then every generated domain's field table is pasted as more
 * rows of the same struct. The render layer's evaluator and `ops debug
 * meaning` therefore read the same array — there is no second ontology for
 * typed domains to drift from, and none of the accessors below know or care
 * which half a row came from.
 *
 * `subsystem` for a domain row is the domain name (telemetry_domains.def) and
 * `path` is TL_PATH(group, member) = "values.<group>.<member>", which is where
 * telemetry_render places the value in the document it evaluates. Those two
 * spellings are the whole contract between the two files. */
static const struct telemetry_field g_fields[] = {
#include "util/telemetry_ontology.def"

/* TL_SUB is the subsystem string for the table that follows; it is redefined
 * around each include because the domain name is not available inside a
 * TL_LEAF expansion. Keep each #define adjacent to its #include. */
#define TL_DOMAIN_META(d_, id_, desc_)
#define TL_GROUP(g_, desc_)
#define TL_GROUP_END(g_)
#define TL_LEAF(g_, m_, ct_, unit_, tier_, rule_, op_, thr_, sev_, \
                means_, implies_, next_) \
    { .subsystem = TL_SUB, .path = TL_PATH(g_, m_), .unit = (unit_), \
      .rule = (rule_), .operand = (op_), .threshold = (thr_), \
      .severity = (sev_), .means = (means_), .implies = (implies_), \
      .next = (next_) },

#define TL_SUB "runtime"
#include "util/telemetry/runtime_fields.def"
#undef TL_SUB
#define TL_SUB "sync"
#include "util/telemetry/sync_fields.def"
#undef TL_SUB
#define TL_SUB "network"
#include "util/telemetry/network_fields.def"
#undef TL_SUB
#define TL_SUB "storage"
#include "util/telemetry/storage_fields.def"
#undef TL_SUB
#define TL_SUB "wallet"
#include "util/telemetry/wallet_fields.def"
#undef TL_SUB
#define TL_SUB "agents"
#include "util/telemetry/agents_fields.def"
#undef TL_SUB
#define TL_SUB "zcode"
#include "util/telemetry/zcode_fields.def"
#undef TL_SUB
#define TL_SUB "metaverse"
#include "util/telemetry/metaverse_fields.def"
#undef TL_SUB

#undef TL_LEAF
#undef TL_GROUP_END
#undef TL_GROUP
#undef TL_DOMAIN_META
};
#undef TELEMETRY_QUESTION
#undef TELEMETRY_ALIAS
#undef TELEMETRY_FIELD

#define TELEMETRY_FIELD(...)
#define TELEMETRY_ALIAS(sub_, prefix_, same_, note_) \
    { .subsystem = (sub_), .prefix = (prefix_), .same_fields_as = (same_), \
      .note = (note_) },
#define TELEMETRY_QUESTION(...)
static const struct telemetry_alias g_aliases[] = {
#include "util/telemetry_ontology.def"
};
#undef TELEMETRY_QUESTION
#undef TELEMETRY_ALIAS
#undef TELEMETRY_FIELD

#define TELEMETRY_FIELD(...)
#define TELEMETRY_ALIAS(...)
#define TELEMETRY_QUESTION(id_, q_, kw_, cmd_, sub_, fields_, how_) \
    { .id = (id_), .question = (q_), .keywords = (kw_), .command = (cmd_), \
      .subsystem = (sub_), .fields = (fields_), .how_to_read = (how_) },
static const struct telemetry_question g_questions[] = {
#include "util/telemetry_ontology.def"
};
#undef TELEMETRY_QUESTION
#undef TELEMETRY_ALIAS
#undef TELEMETRY_FIELD

#define FIELD_COUNT (sizeof(g_fields) / sizeof(g_fields[0]))
#define ALIAS_COUNT (sizeof(g_aliases) / sizeof(g_aliases[0]))
#define QUESTION_COUNT (sizeof(g_questions) / sizeof(g_questions[0]))

/* ── accessors ───────────────────────────────────────────────────────── */

size_t telemetry_field_count(void) { return FIELD_COUNT; }

const struct telemetry_field *telemetry_field_at(size_t idx)
{
    return idx < FIELD_COUNT ? &g_fields[idx] : NULL;
}

const struct telemetry_field *telemetry_field_lookup(const char *subsystem,
                                                     const char *path)
{
    if (!subsystem || !path)
        return NULL;
    for (size_t i = 0; i < FIELD_COUNT; i++) {
        if (strcmp(g_fields[i].subsystem, subsystem) == 0 &&
            strcmp(g_fields[i].path, path) == 0)
            return &g_fields[i];
    }
    return NULL;
}

size_t telemetry_question_count(void) { return QUESTION_COUNT; }

const struct telemetry_question *telemetry_question_at(size_t idx)
{
    return idx < QUESTION_COUNT ? &g_questions[idx] : NULL;
}

bool telemetry_subsystem_covered(const char *subsystem)
{
    if (!subsystem || !subsystem[0])
        return false;
    for (size_t i = 0; i < FIELD_COUNT; i++) {
        if (strcmp(g_fields[i].subsystem, subsystem) == 0)
            return true;
    }
    return false;
}

/* Distinct subsystem names, in table order (the table is grouped, so this is
 * a first-occurrence walk and needs no allocation). */
size_t telemetry_subsystem_count(void)
{
    size_t n = 0;
    for (size_t i = 0; i < FIELD_COUNT; i++) {
        bool seen = false;
        for (size_t j = 0; j < i; j++) {
            if (strcmp(g_fields[i].subsystem, g_fields[j].subsystem) == 0) {
                seen = true;
                break;
            }
        }
        if (!seen)
            n++;
    }
    return n;
}

const char *telemetry_subsystem_at(size_t idx)
{
    size_t n = 0;
    for (size_t i = 0; i < FIELD_COUNT; i++) {
        bool seen = false;
        for (size_t j = 0; j < i; j++) {
            if (strcmp(g_fields[i].subsystem, g_fields[j].subsystem) == 0) {
                seen = true;
                break;
            }
        }
        if (seen)
            continue;
        if (n == idx)
            return g_fields[i].subsystem;
        n++;
    }
    return NULL;
}

const char *telemetry_unit_name(enum telemetry_unit u)
{
    static const char *const names[] = {
        [TFU_COUNT_TOTAL] = "count_total", [TFU_GAUGE] = "gauge",
        [TFU_BOOL] = "bool", [TFU_ENUM] = "enum", [TFU_IDENTITY] = "identity",
        [TFU_SECONDS] = "seconds", [TFU_MICROSECONDS] = "microseconds",
        [TFU_UNIX_TIME] = "unix_time", [TFU_BYTES] = "bytes",
        [TFU_HEIGHT] = "block_height", [TFU_BLOCKS] = "blocks",
        [TFU_BPS_X1000] = "blocks_per_second_x1000",
    };
    return (unsigned)u < sizeof(names) / sizeof(names[0]) ? names[u] : "unknown";
}

const char *telemetry_rule_name(enum telemetry_rule r)
{
    switch (r) {
    case TFR_INFO:            return "info";
    case TFR_EXPECT_ZERO:     return "expect_zero";
    case TFR_EXPECT_NONZERO:  return "expect_nonzero";
    case TFR_EXPECT_TRUE:     return "expect_true";
    case TFR_EXPECT_FALSE:    return "expect_false";
    case TFR_MIN_ABS:         return "min_abs";
    case TFR_MAX_ABS:         return "max_abs";
    case TFR_MIN_RATIO_OF:    return "min_ratio_of";
    case TFR_MAX_RATIO_OF:    return "max_ratio_of";
    }
    return "unknown";
}

const char *telemetry_severity_name(enum telemetry_severity s)
{
    switch (s) {
    case TFS_INFO:     return "info";
    case TFS_WARN:     return "warn";
    case TFS_CRITICAL: return "critical";
    }
    return "unknown";
}

static int format_healthy_range(const struct telemetry_field *f,
                                   char *out, size_t out_sz)
{
    const char *operand = f->operand ? f->operand : "?";
    int n = -1;
    switch (f->rule) {
    case TFR_INFO:
        n = snprintf(out, out_sz, "descriptive (no health verdict)");
        break;
    case TFR_EXPECT_ZERO:
        n = snprintf(out, out_sz, "value == 0");
        break;
    case TFR_EXPECT_NONZERO:
        n = snprintf(out, out_sz, "value != 0");
        break;
    case TFR_EXPECT_TRUE:
        n = snprintf(out, out_sz, "value == true");
        break;
    case TFR_EXPECT_FALSE:
        n = snprintf(out, out_sz, "value == false");
        break;
    case TFR_MIN_ABS:
        n = snprintf(out, out_sz, "value >= %d", f->threshold);
        break;
    case TFR_MAX_ABS:
        n = snprintf(out, out_sz, "value <= %d", f->threshold);
        break;
    case TFR_MIN_RATIO_OF:
        n = snprintf(out, out_sz, "value >= %d.%03d * %s",
                 f->threshold / 1000, f->threshold % 1000, operand);
        break;
    case TFR_MAX_RATIO_OF:
        n = snprintf(out, out_sz, "value <= %d.%03d * %s",
                 f->threshold / 1000, f->threshold % 1000, operand);
        break;
    }
    return n;
}

void telemetry_field_healthy_range(const struct telemetry_field *f,
                                   char *out, size_t out_sz)
{
    if (!out || out_sz == 0) return;
    out[0] = '\0';
    if (!f) return;
    int n = format_healthy_range(f, out, out_sz);
    if (n < 0 || (size_t)n >= out_sz) out[0] = '\0';
}

/* ── JSON rendering ──────────────────────────────────────────────────── */

static void push_field_json(struct json_value *arr,
                            const struct telemetry_field *f)
{
    char range[192];
    struct json_value obj = {0};
    json_set_object(&obj);
    json_push_kv_str(&obj, "subsystem", f->subsystem);
    json_push_kv_str(&obj, "path", f->path);
    json_push_kv_str(&obj, "unit", telemetry_unit_name(f->unit));
    json_push_kv_str(&obj, "rule", telemetry_rule_name(f->rule));
    json_push_kv_str(&obj, "rule_operand", f->operand ? f->operand : "");
    json_push_kv_int(&obj, "rule_threshold", f->threshold);
    telemetry_field_healthy_range(f, range, sizeof(range));
    json_push_kv_str(&obj, "healthy_range", range);
    json_push_kv_str(&obj, "severity_if_unhealthy",
                     telemetry_severity_name(f->severity));
    json_push_kv_str(&obj, "means", f->means);
    json_push_kv_str(&obj, "implies", f->implies);
    json_push_kv_str(&obj, "next", f->next);
    json_push_kv_bool(&obj, "per_element", strstr(f->path, "[]") != NULL);
    json_push_back(arr, &obj);
    json_free(&obj);
}

static void push_question_json(struct json_value *arr,
                               const struct telemetry_question *q)
{
    struct json_value obj = {0};
    json_set_object(&obj);
    json_push_kv_str(&obj, "id", q->id);
    json_push_kv_str(&obj, "question", q->question);
    json_push_kv_str(&obj, "keywords", q->keywords);
    json_push_kv_str(&obj, "command", q->command);
    json_push_kv_str(&obj, "subsystem", q->subsystem);
    json_push_kv_str(&obj, "decisive_fields", q->fields);
    json_push_kv_str(&obj, "how_to_read", q->how_to_read);
    json_push_back(arr, &obj);
    json_free(&obj);
}

/* Does `path` end in the bare field name `name` (after the last '.')? */
static bool path_leaf_is(const char *path, const char *name)
{
    const char *dot = strrchr(path, '.');
    return strcmp(dot ? dot + 1 : path, name) == 0;
}

static void push_fields_json(struct json_value *out, const char *key)
{
    struct json_value fields = {0};
    json_set_array(&fields);
    for (size_t i = 0; i < FIELD_COUNT; i++) {
        const struct telemetry_field *f = &g_fields[i];
        if (key && key[0]) {
            bool subsystem_match = strcmp(f->subsystem, key) == 0;
            bool leaf_match = path_leaf_is(f->path, key);
            if (!subsystem_match && !leaf_match)
                continue;
        }
        push_field_json(&fields, f);
    }
    json_push_kv_int(out, "field_rows_returned", (int64_t)json_size(&fields));
    json_push_kv(out, "fields", &fields);
    json_free(&fields);
}

static void push_aliases_json(struct json_value *out, const char *key)
{
    struct json_value aliases = {0};
    json_set_array(&aliases);
    for (size_t i = 0; i < ALIAS_COUNT; i++) {
        if (key && key[0] && strcmp(g_aliases[i].subsystem, key) != 0)
            continue;
        struct json_value obj = {0};
        json_set_object(&obj);
        json_push_kv_str(&obj, "subsystem", g_aliases[i].subsystem);
        json_push_kv_str(&obj, "prefix", g_aliases[i].prefix);
        json_push_kv_str(&obj, "same_fields_as", g_aliases[i].same_fields_as);
        json_push_kv_str(&obj, "note", g_aliases[i].note);
        json_push_back(&aliases, &obj);
        json_free(&obj);
    }
    json_push_kv(out, "alias_prefixes", &aliases);
    json_free(&aliases);
}

static void push_subsystems_json(struct json_value *out)
{
    struct json_value subs = {0};
    json_set_array(&subs);
    for (size_t i = 0; i < telemetry_subsystem_count(); i++) {
        struct json_value v = {0};
        json_set_str(&v, telemetry_subsystem_at(i));
        json_push_back(&subs, &v);
        json_free(&v);
    }
    json_push_kv(out, "covered_subsystems", &subs);
    json_free(&subs);
}

static void push_questions_json(struct json_value *out, const char *key,
                                bool questions_only)
{
    struct json_value qs = {0};
    json_set_array(&qs);
    for (size_t i = 0; i < QUESTION_COUNT; i++) {
        const struct telemetry_question *q = &g_questions[i];
        if (key && key[0] && !questions_only) {
            if (strcmp(q->subsystem, key) != 0 &&
                !strstr(q->keywords, key) && !strstr(q->fields, key))
                continue;
        }
        push_question_json(&qs, q);
    }
    json_push_kv(out, "questions", &qs);
    json_free(&qs);
}

bool telemetry_ontology_json(struct json_value *out, const char *key)
{
    if (!out)
        LOG_FAIL("telemetry_ontology", "json: out is NULL");
    json_set_object(out);

    bool want_questions = !key || !key[0] || strcmp(key, "questions") == 0;
    bool questions_only = key && strcmp(key, "questions") == 0;

    json_push_kv_str(out, "schema", "zcl.telemetry_ontology.v1");
    json_push_kv_str(out, "source",
                     "platform/modules/util/include/util/telemetry_ontology.def");
    json_push_kv_bool(out, "node_free", true);
    json_push_kv_int(out, "field_rows_total", (int64_t)FIELD_COUNT);

    if (!questions_only) {
        push_fields_json(out, key);
        push_aliases_json(out, key);
        push_subsystems_json(out);
    }
    if (want_questions || (key && key[0]))
        push_questions_json(out, key, questions_only);
    return true;
}

/* ── evaluation ──────────────────────────────────────────────────────── */

/* Resolve a dotted path against a dump body. Returns NULL when any segment is
 * missing or when the path crosses an array (per-element rows are documented,
 * never auto-judged). */
static const struct json_value *resolve_path(const struct json_value *dump,
                                             const char *path)
{
    const struct json_value *cur = dump;
    const char *p = path;
    char seg[128];

    if (!path || !path[0] || strstr(path, "[]"))
        return NULL;
    while (cur && *p) {
        const char *dot = strchr(p, '.');
        size_t len = dot ? (size_t)(dot - p) : strlen(p);
        if (len == 0 || len >= sizeof(seg))
            return NULL;
        memcpy(seg, p, len);
        seg[len] = '\0';
        cur = json_get(cur, seg);
        if (!dot)
            break;
        p = dot + 1;
        if (!*p) return NULL;
    }
    return cur;
}

const char *telemetry_verdict_name(enum telemetry_verdict v)
{
    switch (v) {
    case TV_HEALTHY:       return "healthy";
    case TV_UNHEALTHY:     return "unhealthy";
    case TV_NOT_JUDGED:    return "not_judged";
    case TV_ABSENT:        return "absent";
    case TV_NOT_EVALUATED: return "not_evaluated";
    }
    return "unknown";
}

static enum telemetry_verdict verdict_of(bool healthy)
{
    return healthy ? TV_HEALTHY : TV_UNHEALTHY;
}

/* A non-bool here is "we could not read it", NOT "it is false". The render
 * layer represents an unavailable leaf as JSON null, so a type mismatch must
 * not report a broken flag. */
static enum telemetry_verdict evaluate_bool_rule(
    const struct telemetry_field *f, const struct json_value *v)
{
    if (v->type != JSON_BOOL)
        return TV_ABSENT;
    bool bval = json_get_bool(v);
    return verdict_of(f->rule == TFR_EXPECT_TRUE ? bval : !bval);
}

static enum telemetry_verdict evaluate_int_rule(
    const struct telemetry_field *f, const struct json_value *v)
{
    if (v->type != JSON_INT)
        return TV_ABSENT;
    int64_t n = json_get_int(v);
    switch (f->rule) {
    case TFR_EXPECT_ZERO:
        return verdict_of(n == 0);
    case TFR_EXPECT_NONZERO:
        return verdict_of(n != 0);
    case TFR_MIN_ABS:
        return verdict_of(n >= f->threshold);
    default:
        return verdict_of(n <= f->threshold);
    }
}

/* Exact full-width unsigned product, represented by two uint64_t limbs. */
static void ratio_product(uint64_t a, uint64_t b, uint64_t *hi, uint64_t *lo)
{
    uint64_t upper = 0;
    *hi = 0;
    *lo = 0;
    while (b) {
        if (b & 1) {
            uint64_t old = *lo;
            *lo += a;
            *hi += upper + (*lo < old);
        }
        upper = (upper << 1) | (a >> 63);
        a <<= 1;
        b >>= 1;
    }
}

/* Compare signed products without ever negating INT64_MIN or overflowing
 * their 64-bit magnitudes. Threshold is an int, as declared by the API. */
static int ratio_compare(int64_t value, int64_t base, int threshold)
{
    bool neg_l = value < 0, neg_r = threshold < 0;
    uint64_t a = neg_l ? (uint64_t)(-(value + 1)) + 1 : (uint64_t)value;
    int64_t t = threshold;
    uint64_t b = neg_r ? (uint64_t)(-(t + 1)) + 1 : (uint64_t)t;
    uint64_t lh, ll, rh, rl;
    if (neg_l != neg_r) return neg_l ? -1 : 1;
    ratio_product(a, 1000, &lh, &ll);
    ratio_product((uint64_t)base, b, &rh, &rl);
    int cmp = lh != rh ? (lh > rh ? 1 : -1) :
              ll != rl ? (ll > rl ? 1 : -1) : 0;
    return neg_l ? -cmp : cmp;
}

static enum telemetry_verdict evaluate_ratio_rule(
    const struct telemetry_field *f, const struct json_value *dump,
    const struct json_value *v)
{
    if (v->type != JSON_INT || !f->operand)
        return TV_ABSENT;
    const struct json_value *ov = resolve_path(dump, f->operand);
    if (!ov || ov->type != JSON_INT)
        return TV_ABSENT;
    int64_t base = json_get_int(ov);
    /* A zero or negative denominator carries no ratio information; the
     * operand's own row is where that gets judged, not here. */
    if (base <= 0)
        return TV_NOT_EVALUATED;
    int cmp = ratio_compare(json_get_int(v), base, f->threshold);
    return verdict_of(f->rule == TFR_MIN_RATIO_OF ? cmp >= 0 : cmp <= 0);
}

static enum telemetry_verdict evaluate_resolved_rule(
    const struct telemetry_field *f, const struct json_value *dump,
    const struct json_value *v)
{
    switch (f->rule) {
    case TFR_EXPECT_TRUE:
    case TFR_EXPECT_FALSE:
        return evaluate_bool_rule(f, v);
    case TFR_EXPECT_ZERO:
    case TFR_EXPECT_NONZERO:
    case TFR_MIN_ABS:
    case TFR_MAX_ABS:
        return evaluate_int_rule(f, v);
    case TFR_MIN_RATIO_OF:
    case TFR_MAX_RATIO_OF:
        return evaluate_ratio_rule(f, dump, v);
    case TFR_INFO:
        break;
    }
    return TV_NOT_JUDGED;
}

enum telemetry_verdict telemetry_field_evaluate(
    const struct telemetry_field *f, const struct json_value *dump,
    const struct json_value **out_value)
{
    if (!out_value)
        return TV_NOT_EVALUATED;
    *out_value = NULL;
    if (!f || !dump || !f->path || !f->path[0])
        return TV_NOT_EVALUATED;
    if (strstr(f->path, "[]"))
        return TV_NOT_EVALUATED;

    const struct json_value *v = resolve_path(dump, f->path);
    if (!v)
        return TV_ABSENT;
    *out_value = v;

    return evaluate_resolved_rule(f, dump, v);
}

/* One unhealthy field row becomes one finding object: the leaf's value as it
 * appeared in the dump (int and bool leaves only), then the ontology's own
 * words for what the row means and what to do next. */
static void push_unhealthy_finding_json(struct json_value *findings,
                                        const struct telemetry_field *f,
                                        const struct json_value *value,
                                        enum telemetry_verdict verdict)
{
    char range[192];
    telemetry_field_healthy_range(f, range, sizeof(range));
    struct json_value obj = {0};
    json_set_object(&obj);
    json_push_kv_str(&obj, "path", f->path);
    if (value && value->type == JSON_INT)
        json_push_kv_int(&obj, "value", json_get_int(value));
    else if (value && value->type == JSON_BOOL)
        json_push_kv_bool(&obj, "value", json_get_bool(value));
    json_push_kv_str(&obj, "verdict", telemetry_verdict_name(verdict));
    json_push_kv_str(&obj, "severity",
                     telemetry_severity_name(f->severity));
    json_push_kv_str(&obj, "unit", telemetry_unit_name(f->unit));
    json_push_kv_str(&obj, "healthy_range", range);
    json_push_kv_str(&obj, "means", f->means);
    json_push_kv_str(&obj, "implies", f->implies);
    json_push_kv_str(&obj, "next", f->next);
    json_push_back(findings, &obj);
    json_free(&obj);
}

/* Judge one field row against the dump, fold its verdict into the running
 * counters, and append the finding object when the verdict is unhealthy. */
static void annotate_field_row(const struct telemetry_field *f,
                               const struct json_value *dump,
                               struct json_value *findings,
                               int64_t *evaluated, int64_t *unhealthy,
                               int64_t *absent, int64_t *critical)
{
    const struct json_value *value = NULL;
    enum telemetry_verdict verdict =
        telemetry_field_evaluate(f, dump, &value);
    if (verdict == TV_HEALTHY || verdict == TV_UNHEALTHY)
        (*evaluated)++;
    if (verdict == TV_ABSENT)
        (*absent)++;
    if (verdict != TV_UNHEALTHY)
        return;
    (*unhealthy)++;
    if (f->severity == TFS_CRITICAL)
        (*critical)++;
    push_unhealthy_finding_json(findings, f, value, verdict);
}

bool telemetry_ontology_annotate(const char *subsystem,
                                 const struct json_value *dump,
                                 struct json_value *out)
{
    if (!out)
        LOG_FAIL("telemetry_ontology", "annotate: out is NULL");
    if (!subsystem || !dump)
        LOG_FAIL("telemetry_ontology", "annotate: subsystem and dump required");
    json_set_object(out);
    if (!telemetry_subsystem_covered(subsystem)) {
        json_push_kv_str(out, "subsystem", subsystem);
        json_push_kv_bool(out, "covered", false);
        json_push_kv_str(out, "hint",
                         "no field ontology for this subsystem yet; "
                         "z23 ops meaning lists the covered set");
        LOG_FAIL("telemetry_ontology",
                 "annotate: subsystem '%s' has no field ontology yet",
                 subsystem);
    }

    json_push_kv_str(out, "subsystem", subsystem);
    json_push_kv_bool(out, "covered", true);

    struct json_value findings = {0};
    json_set_array(&findings);
    int64_t evaluated = 0, unhealthy = 0, absent = 0, critical = 0;

    for (size_t i = 0; i < FIELD_COUNT; i++) {
        const struct telemetry_field *f = &g_fields[i];
        if (strcmp(f->subsystem, subsystem) != 0)
            continue;
        annotate_field_row(f, dump, &findings, &evaluated, &unhealthy,
                           &absent, &critical);
    }

    json_push_kv_int(out, "rules_evaluated", evaluated);
    json_push_kv_int(out, "fields_absent", absent);
    json_push_kv_int(out, "unhealthy_count", unhealthy);
    json_push_kv_int(out, "critical_count", critical);
    json_push_kv_bool(out, "healthy", unhealthy == 0);
    json_push_kv(out, "findings", &findings);
    json_free(&findings);
    return true;
}

bool telemetry_ontology_dump_state_json(struct json_value *out,
                                        const char *key)
{
    return telemetry_ontology_json(out, key);
}
