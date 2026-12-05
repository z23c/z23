/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: Exact bundle-serve completion receipts and their bounded read model. */

#include "package_swarm_priv.h"

#include "base/hex.h"

static void serve_receipt_record(struct vcs_swarm_engine *engine,
                                 struct swarm_peer *peer,
                                 const struct vcs_package_swarm_object *want,
                                 uint64_t bytes, uint64_t now)
{
    for (size_t i = 0; i < VCS_SWARM_SERVED_RECEIPT_CAP; ++i) {
        const struct swarm_served_receipt *old = &engine->served[i];
        if (old->used && old->peer == peer->id &&
            !memcmp(old->root, want->package_root, 32))
            return;
    }
    struct swarm_served_receipt *receipt = &engine->served[engine->served_pos];
    if (receipt->used && engine->served_evicted < UINT64_MAX)
        ++engine->served_evicted;
    memset(receipt, 0, sizeof(*receipt));
    receipt->used = true;
    receipt->peer = peer->id;
    receipt->serial = ++engine->served_serial;
    memcpy(receipt->root, want->package_root, 32);
    memcpy(receipt->peer_prefix, peer->key, 8);
    receipt->bytes = bytes;
    receipt->at = now;
    engine->served_pos = (engine->served_pos + 1u) % VCS_SWARM_SERVED_RECEIPT_CAP;
    char root_hex[65], peer_hex[17];
    zcl_hex_encode(want->package_root, 32, root_hex);
    zcl_hex_encode(peer->key, 8, peer_hex);
    LOG_INFO("vcs.swarm", "Bundle served: root=%.16s bytes=%llu to peer=%s at %llu",
             root_hex, (unsigned long long)bytes, peer_hex,
             (unsigned long long)now);
}

static struct swarm_bundle_progress *serve_progress_slot(
    struct swarm_peer *peer, const uint8_t root[32])
{
    for (size_t i = 0; i < peer->bundle_progress_count; ++i)
        if (!memcmp(peer->bundle_progress[i].root, root, 32))
            return &peer->bundle_progress[i];
    size_t slot = peer->bundle_progress_count;
    if (slot < VCS_SWARM_TRANSFER_ROOTS_PER_PEER)
        ++peer->bundle_progress_count;
    else {
        slot = peer->bundle_progress_next;
        peer->bundle_progress_next =
            (uint8_t)((slot + 1u) % VCS_SWARM_TRANSFER_ROOTS_PER_PEER);
    }
    struct swarm_bundle_progress *progress = &peer->bundle_progress[slot];
    memset(progress, 0, sizeof(*progress));
    memcpy(progress->root, root, 32);
    progress->used = true;
    return progress;
}

void vcs_swarm_serve_note_object(struct vcs_swarm_engine *engine,
                                 struct swarm_peer *peer,
                                 const struct vcs_package_swarm_object *want,
                                 bool manifest, uint64_t now)
{
    const struct swarm_public_entry *public =
        &engine->public_cache[want->package_root[0] % VCS_SWARM_PUBLIC_CACHE_SLOTS];
    if (!public->used || memcmp(public->root, want->package_root, 32) ||
        public->shape != VCS_PACKAGE_PUBLIC_BUNDLE ||
        !vcs_swarm_serve_cache_load(engine, want->package_root))
        return;
    const struct vcs_package_manifest *m = &engine->serve_manifest;
    uint32_t chunks = m->count == 1 ? m->files[0].chunk_count : 0;
    if (!chunks || chunks >= 64 || (!manifest && want->file_index != 0)) return;
    struct swarm_bundle_progress *progress =
        serve_progress_slot(peer, want->package_root);
    if (manifest) progress->manifest = true;
    else progress->chunks |= UINT64_C(1) << want->chunk_index;
    uint64_t complete = (UINT64_C(1) << chunks) - 1u;
    if (progress->manifest && progress->chunks == complete) {
        serve_receipt_record(engine, peer, want, m->files[0].size, now);
        progress->manifest = false;
        progress->chunks = 0;
    }
}

bool vcs_swarm_engine_served_status(
    struct vcs_swarm_engine *engine, const uint8_t root[32],
    struct vcs_swarm_served_status *out)
{
    if (!engine || !root || !out) return false;
    memset(out, 0, sizeof(*out));
    pthread_mutex_lock(&engine->lock);
    out->evicted = engine->served_evicted;
    uint64_t latest = 0;
    for (size_t i = 0; i < VCS_SWARM_SERVED_RECEIPT_CAP; ++i) {
        const struct swarm_served_receipt *receipt = &engine->served[i];
        if (!receipt->used || memcmp(receipt->root, root, 32)) continue;
        ++out->served_count;
        if (receipt->serial < latest) continue;
        latest = receipt->serial;
        memcpy(out->last_served_peer, receipt->peer_prefix, 8);
        out->last_served_at = receipt->at;
        out->last_served_bytes = receipt->bytes;
    }
    pthread_mutex_unlock(&engine->lock);
    return true;
}
