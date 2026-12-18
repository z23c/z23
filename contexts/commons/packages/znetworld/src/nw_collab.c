// SPDX-License-Identifier: Apache-2.0
#include "znw_internal.h"

static bool empty(znw_root root)
{
    const znw_root zero = {0};
    return memcmp(root.bytes, zero.bytes, 32) == 0;
}

static size_t find_peer(const znw_world *world, uint64_t peer)
{
    for (size_t i = 0; i < ZNW_PEERS; ++i)
        if (world->grants[i].peer_id == peer)
            return i;
    return ZNW_PEERS;
}

int znw_open(znw_world *world, uint64_t region)
{
    if (!world || !region)
        return ZNW_ERR_INVALID;
    *world = (znw_world){ .region_id = region };
    return ZNW_OK;
}

int znw_permit(znw_world *world, uint64_t peer, uint32_t mask)
{
    if (!world || !world->region_id || !peer || mask > 31)
        return ZNW_ERR_INVALID;
    size_t i = find_peer(world, peer);
    if (i == ZNW_PEERS) {
        if (!mask)
            return ZNW_OK;
        i = find_peer(world, 0);
        if (i == ZNW_PEERS)
            return ZNW_ERR_FULL;
    }
    world->grants[i] = (znw_grant){ .peer_id = mask ? peer : 0, .mask = mask };
    return ZNW_OK;
}

int znw_check(const znw_world *world, uint64_t peer, uint64_t region, uint32_t mask)
{
    if (!world || !world->region_id || !region || !peer || !mask || mask > 31)
        return ZNW_ERR_INVALID;
    size_t i = find_peer(world, peer);
    if (region != world->region_id || i == ZNW_PEERS ||
        (world->grants[i].mask & mask) != mask)
        return ZNW_ERR_PERMISSION;
    return ZNW_OK;
}

int znw_sync(znw_world *world, uint64_t peer, const znw_root *expected,
             const void *bytes, size_t length)
{
    if (!world || !expected || !bytes || !length ||
        znw_overlap(world, sizeof *world, expected, sizeof *expected) ||
        znw_overlap(world, sizeof *world, bytes, length) ||
        znw_overlap(expected, sizeof *expected, bytes, length))
        return ZNW_ERR_INVALID;
    int rc = znw_check(world, peer, world->region_id, ZNW_PERM_VIEW);
    if (rc)
        return rc;
    znw_root actual;
    znw_sha3(bytes, length, &actual);
    if (empty(*expected) || memcmp(actual.bytes, expected->bytes, 32))
        return ZNW_ERR_ASSET;
    world->grants[find_peer(world, peer)].verified = actual;
    return ZNW_OK;
}

static int validate(const znw_world *world, const znw_edit *edit)
{
    uint32_t op = edit->operation;
    if (!edit->edit_seq || edit->cell >= ZNW_CELLS || op < 2 || (op & (op - 1)))
        return ZNW_ERR_INVALID;
    int rc = znw_check(world, edit->peer_id, edit->region_id, op);
    if (rc)
        return rc;
    if (edit->base_world_rev != world->world_rev)
        return ZNW_ERR_CONFLICT;
    if (empty(edit->asset))
        return op == ZNW_PERM_SPAWN_PROP || op == ZNW_PERM_PUBLISH_ASSET
            ? ZNW_ERR_ASSET : ZNW_OK;
    const znw_grant *grant = &world->grants[find_peer(world, edit->peer_id)];
    return memcmp(edit->asset.bytes, grant->verified.bytes, 32) ? ZNW_ERR_ASSET : ZNW_OK;
}

static bool later(const znw_edit *a, const znw_edit *b)
{
    return a->peer_id == b->peer_id ? a->edit_seq > b->edit_seq : a->peer_id > b->peer_id;
}

static bool duplicate(const znw_edit *edits, size_t index)
{
    for (size_t i = 0; i < index; ++i)
        if (edits[i].peer_id == edits[index].peer_id &&
            edits[i].edit_seq == edits[index].edit_seq)
            return true;
    return false;
}

int znw_apply(znw_world *world, const znw_edit *edits, size_t count)
{
    if (!world || !edits || !count || count > ZNW_BATCH ||
        znw_overlap(world, sizeof *world, edits, count * sizeof *edits))
        return ZNW_ERR_INVALID;
    if (world->world_rev == UINT64_MAX)
        return ZNW_ERR_FULL;

    // Select the last canonical operation on each cell before changing any state.
    const znw_edit *winner[ZNW_CELLS] = {0};
    for (size_t i = 0; i < count; ++i) {
        const znw_edit *e = &edits[i];
        int rc = validate(world, e);
        if (rc)
            return rc;
        if (duplicate(edits, i))
            return ZNW_ERR_CONFLICT;
        if (!winner[e->cell] || later(e, winner[e->cell]))
            winner[e->cell] = e;
    }
    for (size_t i = 0; i < ZNW_CELLS; ++i)
        if (winner[i])
            world->cells[i] = *winner[i];
    ++world->world_rev;
    return ZNW_OK;
}
