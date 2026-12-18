/* Copyright 2026 Rhett Creighton - Apache License 2.0 */

#ifndef ZCL_CONTROLLERS_AGENT_IMPACT_RULES_H
#define ZCL_CONTROLLERS_AGENT_IMPACT_RULES_H

#include <stdbool.h>
#include <stddef.h>
#include <string.h>

/* The name-reference reader visits direct C children of these directories.
 * Keep its allocation limit and the pre-proof source check in lockstep. */
#define ZCL_IMPACT_HARNESS_DIR "tests/harness/src"
#define ZCL_IMPACT_LINT_DIR "tools/lint/lintc"
#define ZCL_IMPACT_REFERRER_MAX (1u << 20)

static inline bool agent_impact_referrer_name(const char *name)
{
    size_t n = strlen(name);
    return n >= 3 && strcmp(name + n - 2, ".c") == 0;
}

static inline bool agent_impact_referrer_path(const char *path)
{
    const char *slash = strrchr(path, '/');
    if (!slash || !agent_impact_referrer_name(slash + 1))
        return false;
    size_t dir = (size_t)(slash - path);
    return (dir == sizeof(ZCL_IMPACT_HARNESS_DIR) - 1 &&
          memcmp(path, ZCL_IMPACT_HARNESS_DIR, dir) == 0) ||
         (dir == sizeof(ZCL_IMPACT_LINT_DIR) - 1 &&
          memcmp(path, ZCL_IMPACT_LINT_DIR, dir) == 0);
}

#define ZCL_AGENT_IMPACT_MAX_GROUPS 256
#define ZCL_AGENT_IMPACT_GROUP_MAX 64

struct agent_impact_acc {
    const char *groups[ZCL_AGENT_IMPACT_MAX_GROUPS];
    char group_storage[ZCL_AGENT_IMPACT_MAX_GROUPS][ZCL_AGENT_IMPACT_GROUP_MAX];
    size_t groups_len;
    size_t shared_rule_hits;
    bool code_changed;
    bool docs_only;
    bool consensus_risk;
    bool agent_api_changed;
    bool groups_lost; /* Sticky loss of a unique or overlong token. */
    bool referrer_read_failed; /* Navigation evidence incomplete; not proof selection. */
};

/* Zero-initialize acc. NULL/empty inputs and duplicates are no-ops. A full
 * accumulator or token >= GROUP_MAX sets groups_lost, retaining stored groups
 * and their order. Later additions never clear loss; this is not admission. */
void agent_impact_add_group(struct agent_impact_acc *acc, const char *group);
/* Merge only the group names and their loss indication. */
void agent_impact_merge_groups(struct agent_impact_acc *dst,
                               const struct agent_impact_acc *src);
/* Same loss contract; space, tab and comma delimit tokens. Continues after
 * rejected tokens. NULL inputs are no-ops. */
void agent_impact_add_group_list(struct agent_impact_acc *acc, const char *groups);
bool agent_impact_path_is_direct_development_contract(const char *path);
bool agent_impact_apply_shared_rules(const char *path,
                                     struct agent_impact_acc *acc);
/* Presentation priority only: groups from exact literal alternatives in the
 * same shared rules. Globs/escapes do not match. Does not select a route or
 * change the full impact accumulator's ordering/membership. */
void agent_impact_collect_literal_groups(const char *path,
                                          struct agent_impact_acc *acc);
size_t agent_impact_rule_count(void);

#endif
