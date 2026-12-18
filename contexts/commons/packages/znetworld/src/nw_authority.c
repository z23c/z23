// SPDX-License-Identifier: Apache-2.0
#include "znw_internal.h"

int znw_own(znw_entity *e, uint64_t entity, uint64_t peer, uint64_t region,
            uint32_t margin)
{
    if (!e || !entity || !peer || !region || !margin)
        return ZNW_ERR_INVALID;
    *e = (znw_entity){ .entity_id = entity, .owner_peer_id = peer,
        .region_id = region, .auth_epoch = 1, .margin = margin };
    return ZNW_OK;
}

static int owner(const znw_entity *e, uint64_t peer, uint64_t epoch)
{
    if (!e || !e->entity_id || !e->region_id || !peer || !epoch)
        return ZNW_ERR_INVALID;
    if (peer != e->owner_peer_id || epoch != e->auth_epoch)
        return ZNW_ERR_NOT_OWNER;
    return ZNW_OK;
}

int znw_write(znw_entity *e, uint64_t peer, uint64_t epoch, uint64_t value)
{
    int rc = owner(e, peer, epoch);
    if (rc)
        return rc;
    if (e->handoff_state != ZNW_OWNED)
        return ZNW_ERR_NOT_OWNER;
    e->value = value;
    return ZNW_OK;
}

int znw_offer(znw_entity *e, uint64_t peer, uint64_t epoch,
              uint64_t target, uint64_t region, uint32_t penetration)
{
    int rc = owner(e, peer, epoch);
    if (rc)
        return rc;
    if (!target || !region || target == peer || region == e->region_id)
        return ZNW_ERR_INVALID;
    if (e->handoff_state != ZNW_OWNED || epoch == UINT64_MAX || penetration < e->margin)
        return ZNW_ERR_STATE;
    e->next_peer = target;
    e->next_region = region;
    e->handoff_state = ZNW_PENDING_OUT;
    return ZNW_OK;
}

int znw_ack(znw_entity *e, uint64_t target, uint64_t region, uint64_t epoch)
{
    if (!e || !target || !region || !epoch)
        return ZNW_ERR_INVALID;
    if (e->handoff_state != ZNW_PENDING_OUT || target != e->next_peer ||
        region != e->next_region || epoch != e->auth_epoch)
        return ZNW_ERR_STATE;
    e->handoff_state = ZNW_ACKED;
    return ZNW_OK;
}

int znw_commit(znw_entity *e, uint64_t peer, uint64_t epoch)
{
    int rc = owner(e, peer, epoch);
    if (rc)
        return rc;
    if (e->handoff_state != ZNW_ACKED || !e->next_peer || !e->next_region ||
        epoch == UINT64_MAX)
        return ZNW_ERR_STATE;
    e->owner_peer_id = e->next_peer;
    e->region_id = e->next_region;
    e->next_peer = e->next_region = 0;
    ++e->auth_epoch;
    e->handoff_state = ZNW_OWNED;
    return ZNW_OK;
}
