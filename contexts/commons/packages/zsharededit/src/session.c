/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"
#include <string.h>

static bool set_u64(zcol_draft *draft, const char *key, uint64_t value)
{
    return zcol_set(draft, key, 1, &value, sizeof value);
}

static uint64_t get_u64(const zcol_doc *doc, const char *key)
{
    const zcol_value *value = zcol_get(doc, key);
    uint64_t result = 0;
    if (value && value->present && value->size == sizeof result)
        memcpy(&result, value->bytes, sizeof result);
    return result;
}

static zse_status merge_session(zcol_doc *doc, zcol_draft *draft)
{
    zcol_draft empty;
    zcol_report report;
    if (!zcol_fork(&empty, doc)) return ZSE_INVALID_ARGUMENT;
    zcol_status status = zcol_merge(doc, draft, &empty, ZCOL_POLICY_FAIL_ON_CONFLICT,
                                    doc, NULL, 0, &report);
    return status == ZCOL_OK ? ZSE_OK : ZSE_INVALID_STATE;
}

zse_status zse_session_init(zse_replica *replica, const zse_actor *actor)
{
    zcol_draft draft;
    if (!zcol_fork(&draft, &replica->session) ||
        !zcol_set(&draft, "session/actor/kind", 1, &actor->kind, sizeof(actor->kind)) ||
        !set_u64(&draft, "session/actor/permissions", actor->permissions) ||
        !set_u64(&draft, "session/actor/replica", actor->replica_id) ||
        !set_u64(&draft, "session/scope/first", actor->scope.first) ||
        !set_u64(&draft, "session/scope/last", actor->scope.last))
        return ZSE_INVALID_ARGUMENT;
    return merge_session(&replica->session, &draft);
}

zse_actor zse_session_actor(const zse_replica *replica)
{
    zse_actor actor = {0};
    if (!zse_runtime_ok(replica)) return actor;
    const zcol_value *kind = zcol_get(&replica->session, "session/actor/kind");
    if (!kind || kind->size != sizeof actor.kind) return (zse_actor){0};
    memcpy(&actor.kind, kind->bytes, sizeof actor.kind);
    actor.replica_id = get_u64(&replica->session, "session/actor/replica");
    actor.permissions = (uint32_t)get_u64(&replica->session, "session/actor/permissions");
    actor.scope.first = get_u64(&replica->session, "session/scope/first");
    actor.scope.last = get_u64(&replica->session, "session/scope/last");
    return actor;
}

zse_status zse_session_set_scope(zse_replica *replica, zse_scope scope)
{
    if (!zse_runtime_ok(replica) || scope.first > scope.last)
        return ZSE_INVALID_ARGUMENT;
    if (replica->active) return ZSE_ACTIVE;
    zcol_draft draft;
    if (!zcol_fork(&draft, &replica->session) ||
        !set_u64(&draft, "session/scope/first", scope.first) ||
        !set_u64(&draft, "session/scope/last", scope.last))
        return ZSE_INVALID_ARGUMENT;
    return merge_session(&replica->session, &draft);
}
