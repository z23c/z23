/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * Structured fleet wiki entries (`zcl.fleet_wiki_entry.v1` and `.v2`): the
 * JSON form a wiki page body may take so an agent can find a lesson without
 * reading prose.
 *
 *   { "schema":     "zcl.fleet_wiki_entry.v1" | "zcl.fleet_wiki_entry.v2",
 *     "topic":      slug-like, 1..64 bytes of [a-z0-9-],
 *     "summary":    1..200 bytes,
 *     "lessons":    1..16 of { "rule": 1..200, "why": 0..400,
 *                              "evidence": 0..400
 *                              [, "qualification": {...} (required in v2)] },
 *     "applies_to": 0..16 (1..16 unique in v2) strings of 1..64 bytes,
 *     "updated":    "YYYY-MM-DDTHH:MM:SSZ" }
 *
 * A v2 qualification object transports ONLY exact CAS references, fixed
 * benchmark action, and caller-owned lifecycle/replication snapshots; claimed
 * status keys (lifecycle_status, qualified, invalidation_status, etc.) are
 * refused. Every string is well-formed UTF-8 without control bytes. Only the
 * schema's keys are accepted, each at most once.
 * A page whose body is not such an entry stays a plain text page. */

#ifndef ZCL_SESSION_FLEET_WIKI_ENTRY_H
#define ZCL_SESSION_FLEET_WIKI_ENTRY_H

#include "json/json.h"

#include <stdbool.h>
#include <stddef.h>

#define FLEET_WIKI_ENTRY_SCHEMA "zcl.fleet_wiki_entry.v1"
#define FLEET_WIKI_ENTRY_V2_SCHEMA "zcl.fleet_wiki_entry.v2"
#define FLEET_WIKI_DISCOVERY_IDENTITY_SCHEMA "zcl.fleet_wiki_revision.v1"

enum {
    FLEET_WIKI_ENTRY_SUMMARY_MAX = 200,
    FLEET_WIKI_ENTRY_RULE_MAX = 200,
    FLEET_WIKI_ENTRY_WHY_MAX = 400,
    FLEET_WIKI_ENTRY_EVIDENCE_MAX = 400,
    FLEET_WIKI_ENTRY_LESSONS_MAX = 16,
    FLEET_WIKI_ENTRY_APPLIES_MAX = 16,
    FLEET_WIKI_ENTRY_APPLIES_LEN_MAX = 64,
    FLEET_WIKI_QUAL_MAX_PARENTS = 4,
    FLEET_WIKI_QUAL_MAX_STATEMENTS = 64,
    FLEET_WIKI_QUAL_TARGET_MAX = 63,
    FLEET_WIKI_QUAL_PROFILE_MAX = 31,
    FLEET_WIKI_QUAL_TEXT_MAX = 255,
};

/* Parse and validate `text[0..len)`. On success returns true and `out`
 * (caller-initialised or fresh) owns the parsed object; free it with
 * json_free. On failure returns false, leaves `out` JSON_NULL, and
 * `*why_out` (optional) names the first violated rule as a static string. */
enum fleet_wiki_parse_status { FLEET_WIKI_PARSE_NOT_ENTRY,
    FLEET_WIKI_PARSE_ENTRY, FLEET_WIKI_PARSE_ALLOC_FAILED };
enum fleet_wiki_parse_status fleet_wiki_entry_parse_checked(
    const char *, size_t, struct json_value *, const char **);

bool fleet_wiki_entry_parse(const char *text, size_t len,
                            struct json_value *out, const char **why_out);
bool fleet_wiki_entry_is_v2(const struct json_value *entry);
bool fleet_wiki_entry_hex_root(const struct json_value *v, uint8_t out[32]);

/* `needle` is one or more words separated by blanks (space or tab). An entry
 * matches when every word is a substring of at least one of its topic,
 * summary, applies_to strings, or lesson rules or whys; the words may sit in
 * different fields. Case is folded for ASCII letters only. An empty needle
 * matches every entry; a needle of blanks only matches none. */
bool fleet_wiki_entry_matches(const struct json_value *entry,
                              const char *needle);

#define FLEET_WIKI_MATCH_FIELDS 6
/* Names the fields of `entry` (and `slug`, when non-NULL) that hold a word
 * of `needle`, in the fixed order slug, topic, summary, applies_to, rule,
 * why, when every word is in some field; otherwise (and for an empty
 * needle) yields 0. Writes static strings to `out` and returns their count. */
size_t fleet_wiki_entry_matched_fields(const struct json_value *entry,
    const char *slug, const char *needle, const char *out[FLEET_WIKI_MATCH_FIELDS]);

#define FLEET_WIKI_APPLIES_OUT_MAX 3
#define FLEET_WIKI_APPLIES_OUT_BYTES 96
/* Adds `applies_to` to `item`: the entry's first few applies_to paths,
 * each bounded, so a reader can check a directory-ranked lesson against the
 * code it is about. False when it could not be allocated. */
bool fleet_wiki_entry_push_applies(const struct json_value *entry,
                                   struct json_value *item);

#define FLEET_WIKI_SUMMARY_MAX 120
/* First line of a plain-text page (ends at CR, LF or `len`), at most
 * FLEET_WIKI_SUMMARY_MAX bytes, cut so a UTF-8 sequence is never split. */
void fleet_wiki_plain_summary(const char *text, size_t len,
                              char out[FLEET_WIKI_SUMMARY_MAX + 1]);

/* The same word rule for a plain-text page: fields holding a word of
 * `needle`, in the fixed order slug, title, summary, when every word is in
 * some field. Writes static strings to `out`; an empty needle yields 0. */
size_t fleet_wiki_page_matched_fields(const char *slug, const char *title,
    const char *summary, const char *needle, const char *out[3]);

struct fleet_wiki_entry_query {
    const char *q;
    const char *topic;
    const char *applies_to;
    /* page slug of the row being tested; q also matches it (NULL or empty: not searched) */
    const char *slug;
};
bool fleet_wiki_entry_query_matches(const struct json_value *,
    const struct fleet_wiki_entry_query *);


/* Signed review bodies remain ordinary WIKI ledger objects. The host signing
 * key is the reviewer; an agent label is descriptive, with no Sybil resistance,
 * reputation, permission or execution authority. Targets never follow a slug. */
#define FLEET_WIKI_REVIEW_SCHEMA "zcl.fleet_wiki_review.v1"
enum fleet_wiki_review_status {
    FLEET_WIKI_NOT_REVIEW, FLEET_WIKI_REVIEW_VALID,
    FLEET_WIKI_REVIEW_INVALID, FLEET_WIKI_REVIEW_ALLOC_FAILED
};
/* Valid output owns a JSON object; all other outputs are JSON_NULL.
 * verdict: approve/request-changes/comment; optional integer rating: 1..5;
 * rationale: 1..1000 printable UTF-8 bytes; target: canonical exact id. */
enum fleet_wiki_review_status fleet_wiki_review_parse(
    const char *, size_t, struct json_value *, const char **);

#endif
