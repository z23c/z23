/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * Structured fleet wiki entries. See session/fleet_wiki_entry.h. */

#include "session/fleet_wiki_entry.h"

#include "session/fleet_board_proto.h"
#include "zutf8/zutf8.h"

#include <ctype.h>
#include <string.h>

static bool entry_fail(const char **why_out, const char *why)
{
    if (why_out)
        *why_out = why;
    return false;
}

/* No control character in s[0..n): not C0 (U+0000..U+001F), DEL (U+007F),
 * nor a C1 control (U+0080..U+009F, the two-byte sequence C2 80..9F). `s`
 * is well-formed UTF-8 here, so C2 is a lead byte and never a lone tail. */
static bool entry_printable(const char *s, size_t n)
{
    for (size_t i = 0; i < n; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c < 0x20u || c == 0x7fu)
            return false;
        if (c == 0xC2u && i + 1 < n && (unsigned char)s[i + 1] <= 0x9Fu)
            return false;
    }
    return true;
}

/* A string value of min_len..max_len bytes with no control character. */
static bool entry_text_ok(const struct json_value *v, size_t min_len,
                          size_t max_len)
{
    if (!v || v->type != JSON_STR || !v->val.s)
        return false;
    size_t n = strlen(v->val.s);
    if (n < min_len || n > max_len || !zutf8_validate_n(v->val.s, n))
        return false;
    return entry_printable(v->val.s, n);
}

static bool entry_keys_in(const struct json_value *obj,
                         const char *const *allowed, size_t count)
{
    size_t present = 0;
    for (size_t k = 0; k < count; k++)
        if (json_get(obj, allowed[k]))
            present++;
    /* Every member is one of the allowed keys exactly once: an unknown key
     * or a repeated one makes the member count exceed the keys present. */
    return present == obj->num_children;
}

static unsigned entry_digits2(const char *s)
{
    return (unsigned)(s[0] - '0') * 10u + (unsigned)(s[1] - '0');
}

/* s is "dddd-dd-ddTdd:dd:ddZ" with a digit at every d: a real calendar
 * day, and a time of day inside it. A day past its month's length names
 * no date, and a reader would only shift it into the next month. */
static bool entry_calendar_ok(const char *s)
{
    static const unsigned char length[12] = {31, 28, 31, 30, 31, 30,
                                             31, 31, 30, 31, 30, 31};
    unsigned year = entry_digits2(s) * 100u + entry_digits2(s + 2);
    unsigned month = entry_digits2(s + 5), day = entry_digits2(s + 8);
    if (month < 1u || month > 12u || day < 1u)
        return false;
    /* The Gregorian rule: 2000 and 2024 are leap years, 1900 and 2100 are
     * not. */
    bool leap = month == 2u && year % 4u == 0u &&
                (year % 100u != 0u || year % 400u == 0u);
    unsigned last = length[month - 1u] + (leap ? 1u : 0u);
    return day <= last && entry_digits2(s + 11) <= 23u &&
           entry_digits2(s + 14) <= 59u && entry_digits2(s + 17) <= 59u;
}

/* YYYY-MM-DDTHH:MM:SSZ naming a real UTC calendar day. */
static bool entry_updated_ok(const struct json_value *v)
{
    static const char shape[] = "dddd-dd-ddTdd:dd:ddZ";
    if (!entry_text_ok(v, 20, 20))
        return false;
    const char *s = v->val.s;
    for (size_t i = 0; i < 20; i++) {
        bool digit = shape[i] == 'd';
        if (digit ? !isdigit((unsigned char)s[i]) : s[i] != shape[i])
            return false;
    }
    return entry_calendar_ok(s);
}

bool fleet_wiki_entry_hex_root(const struct json_value *v, uint8_t out[32])
{
    uint8_t tmp[32];
    char canonical[65];
    static const uint8_t zero[32];
    if (!entry_text_ok(v, 64, 64) || !fleet_board_id_from_hex(v->val.s, tmp))
        return false;
    fleet_board_id_to_hex(tmp, canonical);
    if (memcmp(tmp, zero, 32) == 0 || strcmp(canonical, v->val.s) != 0)
        return false;
    if (out) memcpy(out, tmp, 32);
    return true;
}

static bool entry_sorted_roots_ok(const struct json_value *arr, size_t min_len,
                                  size_t max_len, const uint8_t *must_contain)
{
    if (!arr || arr->type != JSON_ARR) return false;
    size_t n = json_size(arr);
    if (n < min_len || n > max_len) return false;
    uint8_t prev[32] = {0};
    bool found = must_contain == NULL;
    for (size_t i = 0; i < n; i++) {
        uint8_t cur[32];
        if (!fleet_wiki_entry_hex_root(json_at(arr, i), cur)) return false;
        if (i > 0 && memcmp(prev, cur, 32) >= 0) return false;
        if (must_contain && memcmp(cur, must_contain, 32) == 0) found = true;
        memcpy(prev, cur, 32);
    }
    return found;
}

static const char *entry_benchmark_action_violation(
    const struct json_value *act)
{
    static const char *const keys[] = {
        "source_sha256", "source_cas_sha3", "input_root_sha3",
        "toolchain_capsule_sha3", "flags_sha3", "environment_sha3",
        "target", "profile", "virtual_workdir", "declared_outputs",
        "resource_policy", "sequence"
    };
    static const struct { const char *key; size_t max; } text_fields[] = {
        {"target", FLEET_WIKI_QUAL_TARGET_MAX},
        {"profile", FLEET_WIKI_QUAL_PROFILE_MAX},
        {"virtual_workdir", FLEET_WIKI_QUAL_TEXT_MAX},
        {"declared_outputs", FLEET_WIKI_QUAL_TEXT_MAX},
        {"resource_policy", FLEET_WIKI_QUAL_TEXT_MAX},
    };
    if (!act || act->type != JSON_OBJ || !entry_keys_in(act, keys, 12))
        return "qualification benchmark_action must have exact 12 keys";
    for (size_t i = 0; i < 6; i++)
        if (!fleet_wiki_entry_hex_root(json_get(act, keys[i]), NULL))
            return "qualification benchmark_action hash must be nonzero lowercase 64-hex";
    for (size_t i = 0; i < sizeof(text_fields) / sizeof(text_fields[0]); i++)
        if (!entry_text_ok(json_get(act, text_fields[i].key), 1,
                           text_fields[i].max))
            return "qualification benchmark_action text field out of bounds";
    const struct json_value *seq = json_get(act, "sequence");
    if (!seq || seq->type != JSON_INT || seq->val.i < 0)
        return "qualification benchmark_action sequence must be non-negative integer";
    return NULL;
}

static const char *entry_snapshot_violation(
    const struct json_value *snap, const char *signer_key,
    size_t min_stmts, const uint8_t heuristic_root[32],
    const uint8_t result_root[32], const uint8_t *must_match_signer,
    uint8_t signer_out[32])
{
    const char *const keys[] = {
        "local_policy_root", signer_key, "heuristic_root",
        "anchor_statement_root", "statement_roots"
    };
    uint8_t signer[32], hr[32], ar[32];
    if (!snap || snap->type != JSON_OBJ || !entry_keys_in(snap, keys, 5))
        return "qualification snapshot must have exact 5 keys";
    if (!fleet_wiki_entry_hex_root(json_get(snap, "local_policy_root"), NULL) ||
        !fleet_wiki_entry_hex_root(json_get(snap, signer_key), signer) ||
        !fleet_wiki_entry_hex_root(json_get(snap, "heuristic_root"), hr) ||
        !fleet_wiki_entry_hex_root(json_get(snap, "anchor_statement_root"), ar))
        return "qualification snapshot roots must be nonzero lowercase 64-hex";
    if (memcmp(hr, heuristic_root, 32) != 0 ||
        memcmp(ar, result_root, 32) != 0 ||
        (must_match_signer && memcmp(signer, must_match_signer, 32) != 0))
        return "qualification snapshot must bind heuristic_root, result_root and signer";
    if (!entry_sorted_roots_ok(json_get(snap, "statement_roots"), min_stmts,
                               FLEET_WIKI_QUAL_MAX_STATEMENTS,
                               min_stmts ? ar : NULL))
        return "qualification snapshot statement_roots invalid or out of bounds";
    if (signer_out) memcpy(signer_out, signer, 32);
    return NULL;
}

static const char *entry_qualification_violation(const struct json_value *q)
{
    static const char *const keys[] = {
        "heuristic_root", "bid_root", "focus_root", "result_root",
        "parent_roots", "benchmark_action", "lifecycle_snapshot",
        "replication_snapshot"
    };
    uint8_t hr[32], rr[32], signer[32];
    if (!q || q->type != JSON_OBJ || !entry_keys_in(q, keys, 8))
        return "lesson qualification must be an object with exact 8 evidence keys";
    if (!fleet_wiki_entry_hex_root(json_get(q, "heuristic_root"), hr) ||
        !fleet_wiki_entry_hex_root(json_get(q, "bid_root"), NULL) ||
        !fleet_wiki_entry_hex_root(json_get(q, "focus_root"), NULL) ||
        !fleet_wiki_entry_hex_root(json_get(q, "result_root"), rr))
        return "lesson qualification roots must be nonzero lowercase 64-hex";
    if (!entry_sorted_roots_ok(json_get(q, "parent_roots"), 0,
                               FLEET_WIKI_QUAL_MAX_PARENTS, NULL))
        return "lesson qualification parent_roots must be 0..4 sorted nonzero roots";
    const char *why = entry_benchmark_action_violation(
        json_get(q, "benchmark_action"));
    if (why) return why;
    why = entry_snapshot_violation(json_get(q, "lifecycle_snapshot"),
                                   "expected_signer", 1, hr, rr, NULL, signer);
    if (why) return why;
    return entry_snapshot_violation(json_get(q, "replication_snapshot"),
                                    "expected_evaluator_signer", 0, hr, rr,
                                    signer, NULL);
}

static const char *entry_lesson_violation(const struct json_value *lesson,
                                          bool v2)
{
    static const char *const keys_v1[] = {"rule", "why", "evidence"};
    static const char *const keys_v2[] = {
        "rule", "why", "evidence", "qualification"
    };
    if (!lesson || lesson->type != JSON_OBJ ||
        !entry_keys_in(lesson, v2 ? keys_v2 : keys_v1, v2 ? 4u : 3u))
        return v2
            ? "each v2 lesson must have only rule, why, evidence and qualification"
            : "each lesson must be an object with only rule, why and evidence";
    if (!entry_text_ok(json_get(lesson, "rule"), 1, FLEET_WIKI_ENTRY_RULE_MAX))
        return "lesson rule must be 1..200 printable bytes";
    if (!entry_text_ok(json_get(lesson, "why"), 0, FLEET_WIKI_ENTRY_WHY_MAX))
        return "lesson why must be 0..400 printable bytes";
    if (!entry_text_ok(json_get(lesson, "evidence"), 0, FLEET_WIKI_ENTRY_EVIDENCE_MAX))
        return "lesson evidence must be 0..400 printable bytes";
    if (v2)
        return entry_qualification_violation(json_get(lesson, "qualification"));
    return NULL;
}

static const char *entry_lessons_violation(const struct json_value *lessons,
                                           bool v2)
{
    size_t n = json_size(lessons);
    if (!lessons || lessons->type != JSON_ARR || n < 1 || n > FLEET_WIKI_ENTRY_LESSONS_MAX)
        return "lessons must be an array of 1..16 objects";
    for (size_t i = 0; i < n; i++) {
        const char *why = entry_lesson_violation(json_at(lessons, i), v2);
        if (why) return why;
    }
    return NULL;
}

static bool entry_applies_ok(const struct json_value *applies, bool v2)
{
    if (!applies || applies->type != JSON_ARR)
        return false;
    size_t n = json_size(applies);
    if (n > FLEET_WIKI_ENTRY_APPLIES_MAX || (v2 && n == 0))
        return false;
    for (size_t i = 0; i < n; i++) {
        if (!entry_text_ok(json_at(applies, i), 1,
                           FLEET_WIKI_ENTRY_APPLIES_LEN_MAX))
            return false;
        for (size_t j = 0; v2 && j < i; j++)
            if (strcmp(json_get_str(json_at(applies, j)),
                       json_get_str(json_at(applies, i))) == 0)
                return false;
    }
    return true;
}

/* Name of the first violated rule, or NULL when the object is a valid
 * entry. */
static const char *entry_violation(const struct json_value *root)
{
    static const char *const keys[] = {"schema", "topic", "summary",
                                       "lessons", "applies_to", "updated"};
    if (!root || root->type != JSON_OBJ || !entry_keys_in(root, keys, 6))
        return "entry must be a JSON object with only the schema's keys";
    const struct json_value *schema = json_get(root, "schema");
    if (!entry_text_ok(schema, 1, 64))
        return "schema must be zcl.fleet_wiki_entry.v1 or zcl.fleet_wiki_entry.v2";
    bool v2 = strcmp(schema->val.s, FLEET_WIKI_ENTRY_V2_SCHEMA) == 0;
    if (!v2 && strcmp(schema->val.s, FLEET_WIKI_ENTRY_SCHEMA) != 0)
        return "schema must be zcl.fleet_wiki_entry.v1 or zcl.fleet_wiki_entry.v2";
    const struct json_value *topic = json_get(root, "topic");
    if (!entry_text_ok(topic, 1, FLEET_BOARD_SLUG_MAX) ||
        !fleet_board_slug_valid(topic->val.s))
        return "topic must be 1..64 bytes of [a-z0-9-]";
    if (!entry_text_ok(json_get(root, "summary"), 1,
                       FLEET_WIKI_ENTRY_SUMMARY_MAX))
        return "summary must be 1..200 printable bytes";
    const char *lesson_error = entry_lessons_violation(json_get(root, "lessons"), v2);
    if (lesson_error) return lesson_error;
    if (!entry_applies_ok(json_get(root, "applies_to"), v2))
        return v2
            ? "v2 applies_to must be 1..16 unique strings of 1..64 bytes"
            : "applies_to must be at most 16 strings of 1..64 bytes";
    if (!entry_updated_ok(json_get(root, "updated")))
        return "updated must be ISO-8601 UTC, YYYY-MM-DDTHH:MM:SSZ";
    return NULL;
}

bool fleet_wiki_entry_is_v2(const struct json_value *entry)
{
    const struct json_value *schema = entry ? json_get(entry, "schema") : NULL;
    return schema && schema->type == JSON_STR && schema->val.s &&
        strcmp(schema->val.s, FLEET_WIKI_ENTRY_V2_SCHEMA) == 0;
}

enum fleet_wiki_parse_status fleet_wiki_entry_parse_checked(
    const char *text, size_t len, struct json_value *out, const char **why_out)
{
    if (why_out) *why_out = NULL;
    if (!text || !out) {
        (void)entry_fail(why_out, "no entry text or output");
        return FLEET_WIKI_PARSE_NOT_ENTRY;
    }
    json_init(out);
    if (len == 0 || text[0] != '{' || !json_valid(text, len)) {
        (void)entry_fail(why_out, "entry is not a JSON object");
        return FLEET_WIKI_PARSE_NOT_ENTRY;
    }
    /* json_valid and json_read share grammar: valid bytes that cannot be
     * materialized are allocation failure, never evidence of absent knowledge. */
    if (!json_read(out, text, len)) {
        json_free(out); json_init(out);
        (void)entry_fail(why_out, "entry allocation failed");
        return FLEET_WIKI_PARSE_ALLOC_FAILED;
    }
    const char *why = entry_violation(out);
    if (why) {
        json_free(out); json_init(out);
        (void)entry_fail(why_out, why);
        return FLEET_WIKI_PARSE_NOT_ENTRY;
    }
    return FLEET_WIKI_PARSE_ENTRY;
}

bool fleet_wiki_entry_parse(const char *text, size_t len,
                            struct json_value *out, const char **why_out)
{
    return fleet_wiki_entry_parse_checked(text, len, out, why_out) ==
        FLEET_WIKI_PARSE_ENTRY;
}

static unsigned char ascii_fold(unsigned char c)
{
    return c >= 'A' && c <= 'Z' ? (unsigned char)(c + ('a' - 'A')) : c;
}

/* Case-insensitive substring (the first nl bytes of needle) over ASCII
 * letters only; every other byte compares exactly. */
static bool contains_folded_n(const char *hay, const char *needle, size_t nl)
{
    if (nl == 0)
        return true;
    for (; *hay; hay++) {
        size_t i = 0;
        while (i < nl && hay[i] &&
               ascii_fold((unsigned char)hay[i]) ==
                   ascii_fold((unsigned char)needle[i]))
            i++;
        if (i == nl)
            return true;
    }
    return false;
}

/* One blank-separated word of a query. */
struct wiki_word {
    const char *p;
    size_t n;
};

static bool word_in(const char *hay, struct wiki_word w)
{
    return hay && contains_folded_n(hay, w.p, w.n);
}


static bool applies_to_matches(const struct json_value *entry,
                               struct wiki_word w)
{
    const struct json_value *applies = json_get(entry, "applies_to");
    for (size_t i = 0; applies && i < json_size(applies); i++)
        if (word_in(json_get_str(json_at(applies, i)), w))
            return true;
    return false;
}

static bool lesson_field_matches(const struct json_value *entry,
                                 const char *key, struct wiki_word w)
{
    const struct json_value *lessons = json_get(entry, "lessons");
    for (size_t i = 0; lessons && i < json_size(lessons); i++)
        if (word_in(json_get_str(json_get(json_at(lessons, i), key)), w))
            return true;
    return false;
}

/* The fields a query searches, in their fixed reporting order: an entry's
 * slug, topic, summary, applies_to, rule and why, or a plain page's slug,
 * title and summary. */
struct wiki_fields {
    const struct json_value *entry; /* NULL for a plain page */
    const char *slug, *title, *summary;
};

/* Bit i set when field i holds w. */
static unsigned word_bits(const struct wiki_fields *f, struct wiki_word w)
{
    unsigned bits = word_in(f->slug, w) ? 1u : 0u;
    if (!f->entry)
        return bits | (word_in(f->title, w) ? 2u : 0u) |
               (word_in(f->summary, w) ? 4u : 0u);
    return bits |
           (word_in(json_get_str(json_get(f->entry, "topic")), w) ? 2u : 0u) |
           (word_in(json_get_str(json_get(f->entry, "summary")), w) ? 4u : 0u) |
           (applies_to_matches(f->entry, w) ? 8u : 0u) |
           (lesson_field_matches(f->entry, "rule", w) ? 16u : 0u) |
           (lesson_field_matches(f->entry, "why", w) ? 32u : 0u);
}

/* The fields holding any word of needle, as bits in reporting order; 0 when
 * needle has no word or some word is in no field. So several words match
 * only an entry that holds every one of them, in any of its fields. */
static unsigned all_words_bits(const struct wiki_fields *f, const char *needle)
{
    unsigned all = 0;
    for (const char *p = needle + strspn(needle, " \t"); *p;
         p += strspn(p, " \t")) {
        struct wiki_word w = {p, strcspn(p, " \t")};
        unsigned bits = word_bits(f, w);
        if (bits == 0)
            return 0;
        all |= bits;
        p += w.n;
    }
    return all;
}

static size_t bit_names(unsigned bits, const char *const *names, size_t count,
                        const char **out)
{
    size_t n = 0;
    for (size_t i = 0; i < count; i++)
        if (bits & (1u << i))
            out[n++] = names[i];
    return n;
}

size_t fleet_wiki_entry_matched_fields(const struct json_value *entry,
    const char *slug, const char *needle, const char *out[FLEET_WIKI_MATCH_FIELDS])
{
    static const char *const names[FLEET_WIKI_MATCH_FIELDS] = {
        "slug", "topic", "summary", "applies_to", "rule", "why"};
    struct wiki_fields f = {.entry = entry, .slug = slug};
    if (!entry || !needle)
        return 0;
    return bit_names(all_words_bits(&f, needle), names,
                     FLEET_WIKI_MATCH_FIELDS, out);
}

void fleet_wiki_plain_summary(const char *text, size_t len,
                              char out[FLEET_WIKI_SUMMARY_MAX + 1])
{
    size_t n = 0;
    while (n < len && text[n] != '\r' && text[n] != '\n')
        n++;
    if (n > FLEET_WIKI_SUMMARY_MAX) {
        n = FLEET_WIKI_SUMMARY_MAX;
        while (n > 0 && ((unsigned char)text[n] & 0xC0) == 0x80)
            n--;
    }
    memcpy(out, text, n);
    out[n] = 0;
}

size_t fleet_wiki_page_matched_fields(const char *slug, const char *title,
    const char *summary, const char *needle, const char *out[3])
{
    static const char *const names[3] = {"slug", "title", "summary"};
    struct wiki_fields f = {.slug = slug, .title = title, .summary = summary};
    if (!needle)
        return 0;
    return bit_names(all_words_bits(&f, needle), names, 3, out);
}

bool fleet_wiki_entry_matches(const struct json_value *entry,
                              const char *needle)
{
    if (!entry || !needle)
        return false;
    if (!needle[0])
        return true;
    const char *fields[FLEET_WIKI_MATCH_FIELDS];
    return fleet_wiki_entry_matched_fields(entry, NULL, needle, fields) > 0;
}

static bool wiki_path_segment_ok(const char *segment, size_t len)
{
    if (!len || (len == 1 && segment[0] == '.') ||
        (len == 2 && !memcmp(segment, "..", 2)))
        return false;
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)segment[i];
        if (c < 0x20 || c == 0x7f || c == '\\')
            return false;
    }
    return true;
}

/* Repository-relative segments, optionally followed by one directory slash. */
static bool wiki_prefix_path_ok(const char *path)
{
    while (*path) {
        size_t len = strcspn(path, "/");
        if (!wiki_path_segment_ok(path, len))
            return false;
        path += len;
        if (*path == '/')
            path++;
    }
    return true;
}

static bool wiki_query_applies(const struct json_value *entry, const char *exact)
{
    if (!exact || !exact[0]) return true;
    size_t len = strlen(exact);
    bool prefix = exact[len - 1] == '/';
    if (prefix && !wiki_prefix_path_ok(exact))
        return false;
    const struct json_value *applies = json_get(entry, "applies_to");
    for (size_t i = 0; i < json_size(applies); i++) {
        const char *label = json_get_str(json_at(applies, i));
        if (prefix) {
            if (!strncmp(label, exact, len) && wiki_prefix_path_ok(label))
                return true;
        } else if (!strcmp(label, exact)) {
            return true;
        }
    }
    return false;
}

bool fleet_wiki_entry_query_matches(const struct json_value *entry,
    const struct fleet_wiki_entry_query *query)
{
    if (!entry || !query || !query->q) return false;
    const char *fields[FLEET_WIKI_MATCH_FIELDS];
    if (query->topic && query->topic[0] &&
        strcmp(json_get_str(json_get(entry, "topic")), query->topic)) return false;
    return wiki_query_applies(entry, query->applies_to) &&
        (!query->q[0] ||
         fleet_wiki_entry_matched_fields(entry, query->slug, query->q,
                                         fields) > 0);
}

static const char *review_violation(const struct json_value *root)
{
    static const char *const keys[] = {
        "schema", "target", "verdict", "rating", "rationale"
    };
    if (!entry_keys_in(root, keys, 5))
        return "review contains unknown or duplicate keys";
    const struct json_value *target = json_get(root, "target");
    uint8_t id[32];
    char canonical[65];
    if (!entry_text_ok(target, 64, 64) ||
        !fleet_board_id_from_hex(target->val.s, id))
        return "review target must be an exact 64-character revision id";
    fleet_board_id_to_hex(id, canonical);
    static const uint8_t zero[32];
    if (memcmp(id, zero, 32) == 0 || strcmp(canonical, target->val.s))
        return "review target must be a nonzero canonical lowercase id";
    const struct json_value *verdict = json_get(root, "verdict");
    if (!entry_text_ok(verdict, 1, 15) ||
        (strcmp(verdict->val.s, "approve") &&
         strcmp(verdict->val.s, "request-changes") &&
         strcmp(verdict->val.s, "comment")))
        return "review verdict must be approve, request-changes or comment";
    const struct json_value *rating = json_get(root, "rating");
    if (rating && (rating->type != JSON_INT || rating->val.i < 1 || rating->val.i > 5))
        return "review rating must be an integer from 1 through 5";
    if (!entry_text_ok(json_get(root, "rationale"), 1, 1000))
        return "review rationale must be 1..1000 printable UTF-8 bytes";
    return NULL;
}


/* Materialization is separate from recognizing the reserved review schema.
 * Invalid JSON, including escaped NUL, remains an inert non-review body. */
static bool review_materialize(const char *text, size_t len,
    struct json_value *out, enum fleet_wiki_review_status *status, const char **why)
{
    size_t start = 0;
    while (text && start < len && (text[start] == ' ' || text[start] == 9 ||
        text[start] == 10 || text[start] == 13)) start++;
    if (!text || start == len || text[start] != '{' || !json_valid(text, len))
        return false;
    if (json_read(out, text, len)) return true;
    json_free(out); json_init(out);
    if (why) *why = "review allocation failed";
    *status = FLEET_WIKI_REVIEW_ALLOC_FAILED;
    return false;
}

enum fleet_wiki_review_status fleet_wiki_review_parse(
    const char *text, size_t len, struct json_value *out, const char **why)
{
    if (why) *why = NULL;
    if (!out) return FLEET_WIKI_REVIEW_INVALID;
    json_init(out);
    enum fleet_wiki_review_status status = FLEET_WIKI_NOT_REVIEW;
    if (!review_materialize(text, len, out, &status, why)) return status;
    const struct json_value *schema = json_get(out, "schema");
    if (out->type != JSON_OBJ || !schema || schema->type != JSON_STR ||
        strcmp(schema->val.s, FLEET_WIKI_REVIEW_SCHEMA)) {
        json_free(out); json_init(out);
        return FLEET_WIKI_NOT_REVIEW;
    }
    const char *violation = review_violation(out);
    if (!violation) return FLEET_WIKI_REVIEW_VALID;
    if (why) *why = violation;
    json_free(out); json_init(out);
    return FLEET_WIKI_REVIEW_INVALID;
}

bool fleet_wiki_entry_push_applies(const struct json_value *entry,
                                   struct json_value *item)
{
    const struct json_value *a = json_get(entry, "applies_to");
    size_t cap = fleet_wiki_entry_is_v2(entry)
        ? FLEET_WIKI_ENTRY_APPLIES_MAX : FLEET_WIKI_APPLIES_OUT_MAX;
    struct json_value out;
    json_init(&out); json_set_array(&out);
    bool ok = true;
    for (size_t i = 0, kept = 0; ok && a && i < json_size(a) &&
                                 kept < cap; i++) {
        const struct json_value *v = json_at(a, i);
        const char *s = v && v->type == JSON_STR ? json_get_str(v) : "";
        struct json_value str;
        if (!s[0] || strlen(s) > FLEET_WIKI_APPLIES_OUT_BYTES) continue;
        json_init(&str); json_set_str(&str, s);
        ok = json_push_back(&out, &str);
        json_free(&str);
        kept++;
    }
    if (ok) ok = json_push_kv(item, "applies_to", &out);
    json_free(&out);
    return ok;
}
