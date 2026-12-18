/* Copyright 2026 Rhett Creighton - Apache License 2.0 */

#include "controllers/agent_impact_rules.h"
#include "platform/glob_match.h"
#include "util/sync.h"

#include <stdint.h>
#include <stdio.h>
#include <string.h>

static void agent_impact_note_group_loss(struct agent_impact_acc *acc)
{
    acc->groups_lost = true;
}

void agent_impact_add_group(struct agent_impact_acc *acc, const char *group)
{
    if (!acc || !group || !group[0])
        return;
    if (strlen(group) >= ZCL_AGENT_IMPACT_GROUP_MAX) {
        agent_impact_note_group_loss(acc);
        return;
    }
    for (size_t i = 0; i < acc->groups_len; i++) {
        if (strcmp(acc->groups[i], group) == 0)
            return;
    }
    if (acc->groups_len <
        sizeof(acc->groups) / sizeof(acc->groups[0])) {
        size_t i = acc->groups_len;
        snprintf(acc->group_storage[i], sizeof(acc->group_storage[i]),
                 "%s", group);
        acc->groups[i] = acc->group_storage[i];
        acc->groups_len++;
    } else {
        agent_impact_note_group_loss(acc);
    }
}

void agent_impact_merge_groups(struct agent_impact_acc *dst,
                               const struct agent_impact_acc *src)
{
    if (!dst || !src) return;
    for (size_t i = 0; i < src->groups_len; ++i)
        agent_impact_add_group(dst, src->groups[i]);
    if (src->groups_lost) dst->groups_lost = true;
}

enum { IMPACT_PATTERN_CAP = 256 };

static bool agent_impact_match_one_pattern(const char *path,
                                           const char *pattern,
                                           size_t len, bool literal_only)
{
    if (!path || !pattern || len == 0)
        return false;

    char buf[IMPACT_PATTERN_CAP];
    if (len >= sizeof(buf))
        return false;
    /* A glob cannot recover a mismatch before its first metacharacter.
     * Stop at escapes too: the existing matcher owns their semantics. */
    for (size_t i = 0; i < len; i++) {
        if (strchr("*?[\\", pattern[i]))
            break;
        if (path[i] != pattern[i])
            return false;
    }
    memcpy(buf, pattern, len);
    buf[len] = 0;
    if (!strpbrk(buf, "*?[\\"))
        return strcmp(buf, path) == 0;
    return !literal_only && platform_glob_match(buf, path, false);
}

static bool agent_impact_match_any_pattern(const char *path,
                                           const char *patterns,
                                           bool literal_only)
{
    if (!path || !path[0] || !patterns || !patterns[0])
        return false;

    const char *start = patterns;
    while (*start) {
        const char *bar = strchr(start, '|');
        size_t len = bar ? (size_t)(bar - start) : strlen(start);
        if (agent_impact_match_one_pattern(path, start, len, literal_only))
            return true;
        if (!bar)
            break;
        start = bar + 1;
    }
    return false;
}

void agent_impact_add_group_list(struct agent_impact_acc *acc,
                                  const char *groups)
{
    if (!acc || !groups)
        return;

    const char *p = groups;
    while (*p) {
        while (*p == ' ' || *p == '\t' || *p == ',')
            p++;
        if (!*p)
            break;
        const char *start = p;
        while (*p && *p != ' ' && *p != '\t' && *p != ',')
            p++;
        size_t len = (size_t)(p - start);
        char group[ZCL_AGENT_IMPACT_GROUP_MAX];
        if (len >= sizeof(group)) {
            agent_impact_note_group_loss(acc);
            continue;
        }
        memcpy(group, start, len);
        group[len] = 0;
        agent_impact_add_group(acc, group);
    }
}

bool agent_impact_path_is_direct_development_contract(const char *path)
{
    if (!path)
        return false;
#define AGENT_DIRECT_DEVELOPMENT_CONTRACT(path_) \
    if (strcmp(path, (path_)) == 0) \
        return true;
#include "controllers/agent_direct_development_contracts.def"
#undef AGENT_DIRECT_DEVELOPMENT_CONTRACT
    return false;
}

struct agent_impact_rule {
    const char *patterns;
    const char *groups;
};

static const struct agent_impact_rule agent_impact_rules[] = {
#define AGENT_IMPACT_RULE(patterns, groups) {patterns, groups},
#include "controllers/agent_impact_rules.def"
#undef AGENT_IMPACT_RULE
};

/* The table remains authoritative. A link names one bounded alternative in
 * that table. Bucket zero holds every glob and escape, all other buckets
 * hold literal candidates whose bytes still have to match. No allocation,
 * no partial publication. An outgrown index falls back to the full scan. */
enum { IMPACT_BUCKETS = 4096, IMPACT_LINKS = 16384 };
struct impact_link {
    uint16_t rule, next, offset;
    uint8_t len, prefix;
};
static struct impact_link impact_links[IMPACT_LINKS + 1];
static uint16_t impact_heads[IMPACT_BUCKETS + 1];
static bool impact_index_ready;
static zcl_once_t impact_once = ZCL_ONCE_INIT;

static size_t impact_bucket(const char *p, size_t len)
{
    uint32_t hash = 0;
    for (size_t i = 0; i < len; i++)
        hash = hash * 31 + (unsigned char)p[i];
    return 1 + hash % IMPACT_BUCKETS;
}

static void impact_build_index(void)
{
    /* A child can retry an initializer interrupted by fork. Discard any
     * inherited heads before reusing the link slots from the beginning. */
    impact_index_ready = false;
    memset(impact_heads, 0, sizeof(impact_heads));
    size_t used = 0;
    if (agent_impact_rule_count() > UINT16_MAX)
        return;
    /* Prepending in reverse rule order keeps every list in table order. */
    for (size_t r = agent_impact_rule_count(); r-- > 0;) {
        const char *patterns = agent_impact_rules[r].patterns;
        for (const char *p = patterns; *p;) {
            const char *bar = strchr(p, '|');
            size_t len = bar ? (size_t)(bar - p) : strlen(p);
            if (len && len < IMPACT_PATTERN_CAP) {
                size_t offset = (size_t)(p - patterns);
                if (used == IMPACT_LINKS || offset > UINT16_MAX)
                    return;
                size_t prefix = strcspn(p, "*?[\\|");
                size_t h = prefix < len ? 0 : impact_bucket(p, len);
                impact_links[++used] = (struct impact_link){
                    (uint16_t)r, impact_heads[h], (uint16_t)offset,
                    (uint8_t)len, (uint8_t)prefix,
                };
                impact_heads[h] = (uint16_t)used;
            }
            if (!bar)
                break;
            p = bar + 1;
        }
    }
    impact_index_ready = true;
}

static bool impact_link_matches(const struct impact_link *link,
                                const char *path, size_t length)
{
    const char *p = agent_impact_rules[link->rule].patterns + link->offset;
    if (link->prefix == link->len)
        return link->len == length && memcmp(p, path, length) == 0;
    if (link->prefix > length || memcmp(p, path, link->prefix))
        return false;
    return agent_impact_match_one_pattern(path, p, link->len, false);
}

static bool impact_scan(const char *path, struct agent_impact_acc *acc,
                        bool literal_only)
{
    bool matched = false;
    for (size_t i = 0; i < agent_impact_rule_count(); i++) {
        const struct agent_impact_rule *rule = &agent_impact_rules[i];
        if (!agent_impact_match_any_pattern(path, rule->patterns, literal_only))
            continue;
        if (!acc)
            return true;
        agent_impact_add_group_list(acc, rule->groups);
        if (!literal_only)
            acc->shared_rule_hits++;
        matched = true;
    }
    return matched;
}

static const struct impact_link *impact_next(uint16_t *exact, uint16_t *glob)
{
    uint16_t *cursor = !*glob || (*exact && impact_links[*exact].rule <
                                            impact_links[*glob].rule)
                     ? exact : glob;
    const struct impact_link *link = &impact_links[*cursor];
    *cursor = link->next;
    return link;
}

static bool impact_apply(const char *path, struct agent_impact_acc *acc,
                         bool literal_only)
{
    if (!path || !*path)
        return false;
    if (!zcl_once_call(&impact_once, impact_build_index) || !impact_index_ready)
        return impact_scan(path, acc, literal_only);
    size_t length = strnlen(path, IMPACT_PATTERN_CAP);
    uint16_t exact = length < IMPACT_PATTERN_CAP
                   ? impact_heads[impact_bucket(path, length)] : 0;
    uint16_t glob = literal_only ? 0 : impact_heads[0];
    size_t previous = SIZE_MAX;
    while (exact || glob) {
        /* Merge by rule number. Multiple alternatives still count once. */
        const struct impact_link *link = impact_next(&exact, &glob);
        size_t r = link->rule;
        if (r == previous || !impact_link_matches(link, path, length))
            continue;
        if (!acc)
            return true;
        agent_impact_add_group_list(acc, agent_impact_rules[r].groups);
        if (!literal_only)
            acc->shared_rule_hits++;
        previous = r;
    }
    return previous != SIZE_MAX;
}

bool agent_impact_apply_shared_rules(const char *path,
                                     struct agent_impact_acc *acc)
{
    return impact_apply(path, acc, false);
}

void agent_impact_collect_literal_groups(const char *path,
                                          struct agent_impact_acc *acc)
{
    if (acc)
        (void)impact_apply(path, acc, true);
}

size_t agent_impact_rule_count(void)
{
    return sizeof(agent_impact_rules) / sizeof(agent_impact_rules[0]);
}
