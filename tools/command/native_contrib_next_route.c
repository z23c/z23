/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: additive routing object on zcl.contrib_next.v1. */
#include "native_contrib_next_priv.h"

static bool cn_drop_obj(struct json_value *drops,
                        const struct zcl_contrib_router_drop_counts *d)
{
    static const char *const keys[5] = {
        "denied_area", "not_allowed_area", "difficulty",
        "forbidden_path", "reserved_other"
    };
    const int vals[5] = {
        d->denied_area, d->not_allowed_area, d->difficulty,
        d->forbidden_path, d->reserved_other
    };
    size_t i;
    for (i = 0; i < 5; i++)
        if (!json_push_kv_int(drops, keys[i], vals[i])) return false;
    return true;
}

static bool cn_route_obj(struct json_value *route,
                         const struct zcl_contrib_router_choice *choice)
{
    struct json_value drops;
    bool ok;
    json_init(&drops);
    json_set_object(&drops);
    ok = json_push_kv_int(route, "target_bps", choice->target_bps) &&
         json_push_kv_int(route, "actual_bps", choice->actual_bps) &&
         json_push_kv_int(route, "deficit_bps", choice->deficit_bps) &&
         cn_drop_obj(&drops, &choice->drops) &&
         json_push_kv(route, "drops", &drops);
    json_free(&drops);
    return ok;
}

bool zcl_contrib_next_push_route(struct json_value *data,
                                 const struct cn_pick *pick)
{
    struct json_value route;
    const char *reason;
    bool ok;
    if (!data || !pick) return false;
    reason = pick->choice.selection_reason;
    json_init(&route);
    json_set_object(&route);
    ok = json_push_kv_str(data, "selection_reason", reason) &&
         cn_route_obj(&route, &pick->choice) &&
         json_push_kv(data, "routing", &route);
    json_free(&route);
    return ok;
}
