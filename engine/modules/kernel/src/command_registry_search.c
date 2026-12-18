/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * discover.search scoring and document emit, split so each function stays
 * under cyclomatic 15. Phrase tiers rank first; word-level scoring with stop
 * words, stemming and vocabulary groups lives in
 * command_registry_search_terms.c. */

#include "kernel/command_registry.h"

#include "command_registry_internal.h"

#include <ctype.h>
#include <string.h>

static bool contains_folded(const char *haystack, const char *needle)
{
    if (!haystack || !needle || !needle[0])
        return false;
    size_t needle_len = strlen(needle);
    for (const unsigned char *h = (const unsigned char *)haystack; *h; h++) {
        size_t i = 0;
        while (i < needle_len && h[i] &&
               tolower(h[i]) == tolower((unsigned char)needle[i]))
            i++;
        if (i == needle_len)
            return true;
    }
    return false;
}

static bool normalize_query(const char *query, char out[129])
{
    /* Out-param honesty: zero before the first fallible check so a caller
     * that reads out after a false return sees zeros, never uninitialized
     * stack — same discipline as dev_vcs_seal_hash(). */
    memset(out, 0, 129);
    if (!query)
        return false;
    size_t pos = 0;
    bool pending_space = false;
    for (const unsigned char *p = (const unsigned char *)query; *p; p++) {
        if (*p < 0x20 && !isspace(*p))
            return false;
        if (isspace(*p)) {
            if (pos)
                pending_space = true;
            continue;
        }
        if (*p >= 0x80 || pos + (pending_space ? 1U : 0U) + 1U >= 129)
            return false;
        if (pending_space)
            out[pos++] = ' ';
        pending_space = false;
        out[pos++] = (char)tolower(*p);
    }
    out[pos] = 0;
    return pos > 0;
}

static int match_exact(const struct zcl_command_spec *spec, const char *query,
                       const char **reason)
{
    if (strcmp(spec->path, query) == 0) {
        *reason = "exact_path";
        return 1000;
    }
    if (command_registry_csv_token_equal(spec->aliases, query)) {
        *reason = "exact_alias";
        return 900;
    }
    if (command_registry_csv_token_equal(spec->tags, query)) {
        *reason = "exact_tag";
        return 700;
    }
    if (strncmp(spec->path, query, strlen(query)) == 0) {
        *reason = "path_prefix";
        return 650;
    }
    return 0;
}

static int match_folded(const struct zcl_command_spec *spec, const char *query,
                        const char **reason)
{
    if (contains_folded(spec->path, query)) {
        *reason = "path";
        return 550;
    }
    if (contains_folded(spec->tags, query)) {
        *reason = "tag";
        return 450;
    }
    if (contains_folded(spec->summary, query)) {
        *reason = "summary";
        return 300;
    }
    return 0;
}

static int command_match_score(const struct zcl_command_spec *spec,
                               const char *query,
                               const struct search_query *terms,
                               const char **reason)
{
    int score = match_exact(spec, query, reason);
    if (score)
        return score;
    int phrase = match_folded(spec, query, reason);
    int scored = command_registry_search_term_score(spec, terms);
    if (scored > phrase) {
        *reason = "terms";
        return scored;
    }
    return phrase;
}

struct search_hit {
    const struct zcl_command_spec *spec;
    const char *reason;
    int score;
};

static bool hit_before(const struct search_hit *a, const struct search_hit *b)
{
    return a->score > b->score ||
           (a->score == b->score && strcmp(a->spec->path, b->spec->path) < 0);
}

static void search_collect(const struct zcl_command_registry *registry,
                           const char *normalized, struct search_hit *hits,
                           size_t *hit_count, size_t *total)
{
    *hit_count = 0;
    *total = 0;
    struct search_query terms;
    command_registry_search_query_parse(normalized, &terms);
    for (size_t i = 0; i < registry->count; i++) {
        const char *reason = NULL;
        int score = command_match_score(&registry->commands[i], normalized, &terms,
                                        &reason);
        if (score == 0)
            continue;
        (*total)++;
        struct search_hit candidate = {.spec = &registry->commands[i],
                                       .reason = reason,
                                       .score = score};
        size_t insert = *hit_count;
        while (insert > 0 && hit_before(&candidate, &hits[insert - 1]))
            insert--;
        if (insert >= ZCL_COMMAND_SEARCH_LIMIT)
            continue;
        size_t end = *hit_count < ZCL_COMMAND_SEARCH_LIMIT
                         ? *hit_count
                         : ZCL_COMMAND_SEARCH_LIMIT - 1;
        while (end > insert) {
            hits[end] = hits[end - 1];
            end--;
        }
        hits[insert] = candidate;
        if (*hit_count < ZCL_COMMAND_SEARCH_LIMIT)
            (*hit_count)++;
    }
}

/* Transport requirements only. Positional arguments can be optional. */
static bool search_required_keys(struct json_value *keys,
                                 const struct zcl_command_spec *spec)
{
    const char *at = spec->input_keys;
    while (at && *at) {
        size_t len = strcspn(at, ",");
        char key[128];
        if (!len || len >= sizeof(key)) return false;
        memcpy(key, at, len);
        key[len] = 0;
        struct zcl_command_input_descriptor d;
        if (zcl_command_registry_input_descriptor(spec, key, &d) && d.required) {
            struct json_value item;
            json_init(&item);
            json_set_str(&item, key);
            bool ok = json_get_str(&item) && json_push_back(keys, &item);
            json_free(&item);
            if (!ok) return false;
        }
        at += len;
        if (*at) at++;
    }
    return true;
}

static bool search_brief(struct json_value *match,
                         const struct zcl_command_spec *spec)
{
    struct json_value keys, policy;
    json_init(&keys);
    json_set_array(&keys);
    json_init(&policy);
    json_set_object(&policy);
    bool ok = search_required_keys(&keys, spec) &&
        json_push_kv_str(match, "summary", spec->summary) &&
        json_push_kv(match, "required_keys", &keys) &&
        json_push_kv_str(match, "example", spec->example ? spec->example : "") &&
        json_push_kv_str(&policy, "layer", zcl_command_layer_name(spec->layer)) &&
        json_push_kv_str(&policy, "effect", zcl_command_effect_name(spec->effect)) &&
        json_push_kv_str(&policy, "risk", zcl_command_risk_name(spec->risk)) &&
        json_push_kv_str(&policy, "authority", zcl_command_authority_name(spec->authority)) &&
        json_push_kv_str(&policy, "confirmation", zcl_command_confirmation_name(spec->confirmation)) &&
        json_push_kv(match, "policy", &policy);
    json_free(&policy);
    json_free(&keys);
    return ok;
}

static bool search_push_match(struct json_value *matches,
                              const struct search_hit *hit, bool brief)
{
    struct json_value match;
    json_init(&match);
    json_set_object(&match);
    bool ok = json_push_kv_str(&match, "path", hit->spec->path) &&
              json_push_kv_str(&match, "reason", hit->reason) &&
              json_push_kv_str(&match, "risk",
                               zcl_command_risk_name(hit->spec->risk)) &&
              json_push_kv_str(&match, "latency",
                               zcl_command_latency_name(hit->spec->latency)) &&
              json_push_kv_str(&match, "availability",
                               zcl_command_availability_name(
                                   hit->spec->availability)) &&
              (!brief || search_brief(&match, hit->spec)) &&
              json_push_back(matches, &match);
    json_free(&match);
    return ok;
}

static bool search_push_next(struct json_value *root,
                             const struct search_hit *hit)
{
    struct json_value next, input;
    json_init(&next);
    json_init(&input);
    json_set_object(&next);
    json_set_object(&input);
    bool ok = json_push_kv_str(&next, "command", "discover.describe") &&
              json_push_kv_str(&input, "path", hit->spec->path) &&
              json_push_kv(&next, "input", &input) &&
              json_push_kv(root, "next", &next);
    json_free(&input);
    json_free(&next);
    return ok;
}

static bool search_emit(struct json_value *root, struct json_value *matches,
                        const char *normalized, const char *digest,
                        const struct search_hit *hits, size_t hit_count,
                        size_t total, bool brief)
{
    bool ok = json_push_kv_str(root, "schema", "zcl.command_search.v1") &&
              json_push_kv_str(root, "query", normalized) &&
              json_push_kv_str(root, "registry_digest", digest);
    for (size_t i = 0; ok && i < hit_count; i++)
        ok = search_push_match(matches, &hits[i], brief);
    ok = ok && json_push_kv(root, "matches", matches) &&
         json_push_kv_int(root, "count", (int64_t)hit_count) &&
         json_push_kv_int(root, "total_matches", (int64_t)total) &&
         json_push_kv_bool(root, "truncated", total > hit_count);
    if (hit_count > 0)
        ok = ok && search_push_next(root, &hits[0]);
    return ok;
}

static size_t search_json(
    const struct zcl_command_registry *registry, const char *query, char *out,
    size_t out_size, bool brief)
{
    char normalized[129] = {0};
    if (!registry || !normalize_query(query, normalized))
        return 0;
    struct search_hit hits[ZCL_COMMAND_SEARCH_LIMIT] = {0};
    size_t hit_count = 0, total = 0;
    search_collect(registry, normalized, hits, &hit_count, &total);

    char digest[72];
    zcl_command_registry_digest(registry, digest);
    struct json_value root, matches;
    json_init(&root);
    json_init(&matches);
    json_set_object(&root);
    json_set_array(&matches);
    bool ok = search_emit(&root, &matches, normalized, digest, hits, hit_count,
                          total, brief);
    size_t result =
        ok ? command_registry_write_bounded_json(&root, out, out_size,
                                                 ZCL_COMMAND_LIST_BUDGET)
           : 0;
    json_free(&matches);
    json_free(&root);
    return result;
}

size_t zcl_command_registry_search_json(
    const struct zcl_command_registry *registry, const char *query,
    char *out, size_t out_size)
{
    return search_json(registry, query, out, out_size, false);
}

size_t zcl_command_registry_search_brief_json(
    const struct zcl_command_registry *registry, const char *query,
    char *out, size_t out_size)
{
    return search_json(registry, query, out, out_size, true);
}
