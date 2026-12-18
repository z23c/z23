/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * purpose: Bounded immutable world state publication and rollback. */
#include "vcs/zcode_world_epoch.h"
#include "base/serialize_le.h"
#include "base/safe_alloc.h"
#include "sha3/sha3.h"
#include "util/sync.h"
#include <stdatomic.h>
#include <limits.h>
#include <stdlib.h>
#include <string.h>

#if defined(VCS_WORLD_EPOCH_TESTING) || defined(ZCL_TESTING)
static _Atomic bool test_pause, test_waiting, test_copy_pause, test_copy_waiting;
#endif
#define SLOT_COUNT 5u
#define PAGE_COUNT (VCS_WORLD_EPOCH_PAGES * SLOT_COUNT)
struct world_page {
    uint64_t x[VCS_WORLD_EPOCH_ITEMS], y[VCS_WORLD_EPOCH_ITEMS];
    uint8_t root[32];
    unsigned refs;
};
struct vcs_world_snapshot {
    struct vcs_zcode_hotswap_world world;
    struct world_page *pages[VCS_WORLD_EPOCH_PAGES];
    uint8_t state[32], tuple[32];
    uint64_t publication;
    _Atomic unsigned readers;
    _Atomic bool reserved;
    struct vcs_world_snapshot *base, *rollback;
    char rollback_slot[VCS_ZCODE_HOTSWAP_SLOT_ID_MAX];
    bool used;
};
struct vcs_world_epoch {
    zcl_mutex_t mutex;
    _Atomic(struct vcs_world_snapshot *) active;
    _Atomic(struct vcs_world_snapshot *) pending, ready;
    struct vcs_world_snapshot slots[SLOT_COUNT];
    struct world_page pages[PAGE_COUNT];
};
static void hash_page(const struct world_page *p, uint8_t out[32])
{
    struct sha3_256_ctx h; uint8_t word[8]; const uint8_t tag = 0;
    sha3_256_init(&h); sha3_256_write(&h, &tag, 1);
    for (size_t i = 0; i < VCS_WORLD_EPOCH_ITEMS; ++i) {
        zcl_write_u64_le(word, p->x[i]); sha3_256_write(&h, word, 8);
    }
    for (size_t i = 0; i < VCS_WORLD_EPOCH_ITEMS; ++i) {
        zcl_write_u64_le(word, p->y[i]); sha3_256_write(&h, word, 8);
    }
    sha3_256_finalize(&h, out);
}
static void hash_state(const struct vcs_world_snapshot *s, bool full, uint8_t out[32])
{
    struct sha3_256_ctx h; uint8_t root[32]; const uint8_t tag = 1;
    sha3_256_init(&h); sha3_256_write(&h, &tag, 1);
    for (size_t i = 0; i < VCS_WORLD_EPOCH_PAGES; ++i) {
        if (full) hash_page(s->pages[i], root); else memcpy(root, s->pages[i]->root, 32);
        sha3_256_write(&h, root, 32);
    }
    sha3_256_finalize(&h, out);
}
static void hash_tuple(const struct vcs_world_snapshot *s, uint8_t out[32])
{
    struct sha3_256_ctx h; const uint8_t tag = 2;
    sha3_256_init(&h); sha3_256_write(&h, &tag, 1);
    sha3_256_write(&h, s->world.world_root, 32);
    sha3_256_write(&h, s->state, 32); sha3_256_finalize(&h, out);
}
static void clear_slot(struct vcs_world_snapshot *s)
{
    if (s->used) for (size_t i = 0; i < VCS_WORLD_EPOCH_PAGES; ++i) --s->pages[i]->refs;
    memset(&s->world, 0, sizeof(s->world)); memset(s->pages, 0, sizeof(s->pages));
    memset(s->state, 0, sizeof(s->state)); memset(s->tuple, 0, sizeof(s->tuple));
    memset(s->rollback_slot, 0, sizeof(s->rollback_slot));
    s->base = NULL; s->rollback = NULL; s->publication = 0; s->used = false;
    atomic_store(&s->readers, 0); atomic_store(&s->reserved, false);
}
static struct vcs_world_snapshot *copy_slot(struct vcs_world_epoch *e,
                                            const struct vcs_world_snapshot *source)
{
#if defined(VCS_WORLD_EPOCH_TESTING) || defined(ZCL_TESTING)
    atomic_store(&test_copy_waiting, true);
    while (atomic_load(&test_copy_pause)) { }
    atomic_store(&test_copy_waiting, false);
#endif
    for (size_t i = 0; i < SLOT_COUNT; ++i) {
        struct vcs_world_snapshot *s = &e->slots[i];
        struct vcs_world_snapshot *active = atomic_load(&e->active);
        if (s == source || s == source->rollback || s == active || s == active->rollback || atomic_load(&s->readers) || atomic_load(&s->reserved)) continue;
        active = atomic_load(&e->active);
        if (s == active || s == active->rollback) continue;
        clear_slot(s);
        s->world = source->world; memcpy(s->pages, source->pages, sizeof(s->pages));
        memcpy(s->state, source->state, 32); memcpy(s->tuple, source->tuple, 32);
        s->publication = source->publication; s->rollback = source->rollback;
        memcpy(s->rollback_slot, source->rollback_slot, sizeof(s->rollback_slot));
        s->used = true; atomic_store(&s->reserved, true);
        for (size_t j = 0; j < VCS_WORLD_EPOCH_PAGES; ++j) ++s->pages[j]->refs;
        return s;
    }
    return NULL;
}
static bool update_page(struct vcs_world_epoch *e, struct vcs_world_snapshot *s,
                        size_t index, const uint64_t *x, const uint64_t *y)
{
    if (index >= VCS_WORLD_EPOCH_PAGES || !x || !y) return false;
    struct world_page *p = NULL;
    for (size_t i = 0; i < PAGE_COUNT; ++i) if (!e->pages[i].refs) { p = &e->pages[i]; break; }
    if (!p) return false;
    *p = *s->pages[index]; p->refs = 1; --s->pages[index]->refs; s->pages[index] = p;
    for (size_t i = 0; i < VCS_WORLD_EPOCH_ITEMS; ++i) {
        p->x[i] = x[i]; p->y[i] = y[i];
    }
    return true;
}
static void publish(struct vcs_world_epoch *e, struct vcs_world_snapshot *s)
{
    hash_state(s, false, s->state); hash_tuple(s, s->tuple);
    atomic_store_explicit(&e->active, s, memory_order_release);
}
static bool initial_world_valid(const struct vcs_zcode_hotswap_world *world)
{
    if (!world || !world->slot_count || world->slot_count > VCS_ZCODE_HOTSWAP_MAX_SLOTS ||
        world->quarantine_count > VCS_ZCODE_HOTSWAP_MAX_QUARANTINE) return false;
    for (size_t i = 0; i < world->slot_count; ++i) {
        const struct vcs_zcode_hotswap_slot_state *s = &world->slots[i];
        if (!memchr(s->spec.slot_id, 0, sizeof(s->spec.slot_id)) || s->has_staged || s->has_rollback)
            return false;
    }
    return true;
}
struct vcs_world_epoch *vcs_world_epoch_create(const struct vcs_zcode_hotswap_world *world, const uint64_t *x, const uint64_t *y)
{
    uint8_t root[32];
    if (!initial_world_valid(world) || !x || !y || vcs_zcode_hotswap_world_root(world, root) != VCS_ZCODE_HS_OK ||
        memcmp(root, world->world_root, 32)) return NULL;
    struct vcs_world_epoch *e = zcl_calloc(1, sizeof(*e), "world_epoch"); if (!e) return NULL;
    zcl_mutex_init(&e->mutex);
    atomic_init(&e->pending, NULL); atomic_init(&e->ready, NULL);
    for (size_t i = 0; i < SLOT_COUNT; ++i) { atomic_init(&e->slots[i].readers, 0); atomic_init(&e->slots[i].reserved, false); }
    struct vcs_world_snapshot *s = &e->slots[0];
    s->world = *world; s->used = true;
    for (size_t i = 0; i < VCS_WORLD_EPOCH_PAGES; ++i) {
        struct world_page *p = &e->pages[i]; p->refs = 1; s->pages[i] = p;
        for (size_t j = 0; j < VCS_WORLD_EPOCH_ITEMS; ++j) {
            p->x[j] = x[i * VCS_WORLD_EPOCH_ITEMS + j]; p->y[j] = y[i * VCS_WORLD_EPOCH_ITEMS + j];
        }
        hash_page(p, p->root);
    }
    atomic_init(&e->active, NULL); publish(e, s); return e;
}
bool vcs_world_epoch_destroy(struct vcs_world_epoch *e)
{
    if (!e)
        return false;
    zcl_mutex_lock(&e->mutex);
    for (size_t i = 0; i < SLOT_COUNT; ++i) if (e->slots[i].readers) {
        zcl_mutex_unlock(&e->mutex); return false;
    }
    zcl_mutex_unlock(&e->mutex); zcl_mutex_destroy(&e->mutex); free(e); return true;
}
const struct vcs_world_snapshot *vcs_world_epoch_acquire(struct vcs_world_epoch *e)
{
    if (!e)
        return NULL;
    zcl_mutex_lock(&e->mutex);
    struct vcs_world_snapshot *s = atomic_load_explicit(&e->active, memory_order_acquire);
    if (atomic_load(&s->readers) == UINT_MAX) { zcl_mutex_unlock(&e->mutex); return NULL; }
    atomic_fetch_add(&s->readers, 1); zcl_mutex_unlock(&e->mutex); return s;
}
void vcs_world_epoch_release(struct vcs_world_epoch *e, const struct vcs_world_snapshot *s)
{
    if (!e || !s)
        return;
    zcl_mutex_lock(&e->mutex);
    for (size_t i = 0; i < SLOT_COUNT; ++i) if (s == &e->slots[i] && e->slots[i].readers) {
        --e->slots[i].readers; break;
    }
    zcl_mutex_unlock(&e->mutex);
}
static struct vcs_world_snapshot *reserve_snapshot(struct vcs_world_epoch *e, size_t page,
                                                    const uint64_t *x, const uint64_t *y,
                                                    bool transition)
{
    zcl_mutex_lock(&e->mutex);
    struct vcs_world_snapshot *old = atomic_load(&e->active);
    struct vcs_world_snapshot *s = NULL;
    if (!atomic_load(&e->pending) && !(transition && old->rollback) && old->publication != UINT64_MAX &&
        atomic_load(&old->readers) != UINT_MAX && (!old->rollback || atomic_load(&old->rollback->readers) != UINT_MAX))
        s = copy_slot(e, old);
    if (s && !update_page(e, s, page, x, y)) { clear_slot(s); s = NULL; }
    if (s) {
        s->base = old; atomic_fetch_add(&old->readers, 1);
        if (s->rollback) atomic_fetch_add(&s->rollback->readers, 1);
        atomic_store(&e->pending, s);
    }
    zcl_mutex_unlock(&e->mutex); return s;
}
static enum vcs_zcode_hotswap_result prepare_graph(
    struct vcs_world_snapshot *s, const struct vcs_zcode_plugin_module_v1 *module,
    const struct vcs_zcode_shadow_observation *obs, const struct vcs_zcode_hotswap_policy *policy,
    int64_t now)
{
    if (!module) return VCS_ZCODE_HS_OK;
    enum vcs_zcode_hotswap_result r = vcs_zcode_hotswap_stage(&s->world, module, obs, policy, now);
    if (r == VCS_ZCODE_HS_OK)
        r = vcs_zcode_hotswap_commit_frame(&s->world, module->slot_id, policy, 0, 0, 0, 0, 0, NULL);
    if (r == VCS_ZCODE_HS_OK && !memcmp(s->world.world_root, s->base->world.world_root, 32))
        return VCS_ZCODE_HS_BAD_INPUT;
    if (r == VCS_ZCODE_HS_OK) {
        s->rollback = s->base; memcpy(s->rollback_slot, module->slot_id, sizeof(s->rollback_slot));
    }
    return r;
}
enum vcs_zcode_hotswap_result vcs_world_epoch_prepare(
    struct vcs_world_epoch *e, size_t page, const uint64_t *x, const uint64_t *y,
    const struct vcs_zcode_plugin_module_v1 *module,
    const struct vcs_zcode_shadow_observation *obs, const struct vcs_zcode_hotswap_policy *policy,
    int64_t now)
{
    if (!e || !x || !y || page >= VCS_WORLD_EPOCH_PAGES || (module && !policy)) return VCS_ZCODE_HS_BAD_INPUT;
    struct vcs_world_snapshot *s = reserve_snapshot(e, page, x, y, module != NULL);
    if (!s) return VCS_WORLD_EPOCH_BUSY;
#if defined(VCS_WORLD_EPOCH_TESTING) || defined(ZCL_TESTING)
    atomic_store(&test_waiting, true);
    while (atomic_load(&test_pause)) { }
    atomic_store(&test_waiting, false);
#endif
    hash_page(s->pages[page], s->pages[page]->root);
    enum vcs_zcode_hotswap_result r = prepare_graph(s, module, obs, policy, now);
    if (r == VCS_ZCODE_HS_OK) {
        s->publication++; hash_state(s, false, s->state); hash_tuple(s, s->tuple);
        atomic_store(&e->ready, s);
    } else {
        atomic_fetch_sub(&s->base->readers, 1);
        if (s->rollback) atomic_fetch_sub(&s->rollback->readers, 1);
        atomic_store(&e->pending, NULL); atomic_store(&s->reserved, false);
    }
    return r;
}
static bool publish_bound(struct vcs_world_epoch *e, const uint8_t *expected)
{
    if (!e) return false;
    struct vcs_world_snapshot *s = atomic_exchange(&e->ready, NULL);
    if (!s) return false;
    struct vcs_world_snapshot *base = s->base;
    bool ok = (!expected || !memcmp(expected, s->tuple, 32)) &&
              atomic_compare_exchange_strong(&e->active, &base, s);
    atomic_fetch_sub(&s->base->readers, 1);
    if (s->rollback && s->rollback != s->base) atomic_fetch_sub(&s->rollback->readers, 1);
    atomic_store(&e->pending, NULL); atomic_store(&s->reserved, false);
    return ok;
}
bool vcs_world_epoch_publish(struct vcs_world_epoch *e)
{
    return publish_bound(e, NULL);
}
bool vcs_world_epoch_publish_expected(struct vcs_world_epoch *e, const uint8_t expected_tuple[32])
{
    return expected_tuple && publish_bound(e, expected_tuple);
}
void vcs_world_epoch_cancel(struct vcs_world_epoch *e)
{
    if (!e) return;
    struct vcs_world_snapshot *s = atomic_exchange(&e->ready, NULL);
    if (!s) return;
    atomic_fetch_sub(&s->base->readers, 1);
    if (s->rollback && s->rollback != s->base) atomic_fetch_sub(&s->rollback->readers, 1);
    atomic_store(&e->pending, NULL); atomic_store(&s->reserved, false);
}
bool vcs_world_epoch_retire(struct vcs_world_epoch *e, const char *slot)
{
    if (!e || !slot) return false;
    zcl_mutex_lock(&e->mutex);
    struct vcs_world_snapshot *old = atomic_load(&e->active);
    struct vcs_world_snapshot *s = NULL;
    if (old->rollback && !strcmp(slot, old->rollback_slot) && old->publication != UINT64_MAX)
        s = copy_slot(e, old);
    bool ok = false;
    if (s) {
        s->rollback = NULL; memset(s->rollback_slot, 0, sizeof(s->rollback_slot)); s->publication++;
        ok = atomic_compare_exchange_strong(&e->active, &old, s);
        atomic_store(&s->reserved, false);
    }
    zcl_mutex_unlock(&e->mutex); return ok;
}
enum vcs_zcode_hotswap_result vcs_world_epoch_health(
    struct vcs_world_epoch *e, const char *slot, uint32_t observed_us, uint32_t fault)
{
    if (!e || !slot) return VCS_ZCODE_HS_BAD_INPUT;
    zcl_mutex_lock(&e->mutex);
    struct vcs_world_snapshot *old = atomic_load(&e->active);
    struct vcs_world_snapshot *s = old->publication == UINT64_MAX ? NULL : copy_slot(e, old);
    enum vcs_zcode_hotswap_result r = VCS_WORLD_EPOCH_BUSY;
    if (s) {
        bool owned = old->rollback && !strcmp(slot, old->rollback_slot);
        if (!owned) for (size_t i = 0; i < s->world.slot_count; ++i)
            if (!strcmp(slot, s->world.slots[i].spec.slot_id)) s->world.slots[i].has_rollback = false;
        r = vcs_zcode_hotswap_report_health(&s->world, slot, observed_us, fault, NULL);
        if (r == VCS_ZCODE_HS_ROLLED_BACK && owned) {
            for (size_t i = 0; i < VCS_WORLD_EPOCH_PAGES; ++i) {
                --s->pages[i]->refs; s->pages[i] = old->rollback->pages[i]; ++s->pages[i]->refs;
            }
            s->rollback = NULL; memset(s->rollback_slot, 0, sizeof(s->rollback_slot));
        }
        if (r == VCS_ZCODE_HS_ROLLED_BACK || r == VCS_ZCODE_HS_NO_ROLLBACK) {
            s->publication++; hash_state(s, false, s->state); hash_tuple(s, s->tuple);
            if (!atomic_compare_exchange_strong(&e->active, &old, s)) r = VCS_ZCODE_HS_BAD_INPUT;
        }
        atomic_store(&s->reserved, false);
    }
    zcl_mutex_unlock(&e->mutex); return r;
}
bool vcs_world_snapshot_verify(const struct vcs_world_snapshot *s)
{
    uint8_t root[32]; if (!s) return false;
    if (vcs_zcode_hotswap_world_root(&s->world, root) != VCS_ZCODE_HS_OK || memcmp(root, s->world.world_root, 32)) return false;
    hash_state(s, true, root); if (memcmp(root, s->state, 32)) return false;
    hash_tuple(s, root); return memcmp(root, s->tuple, 32) == 0;
}
bool vcs_world_snapshot_page(const struct vcs_world_snapshot *s, size_t page,
                             uint64_t x[VCS_WORLD_EPOCH_ITEMS], uint64_t y[VCS_WORLD_EPOCH_ITEMS])
{
    if (!s || page >= VCS_WORLD_EPOCH_PAGES || !x || !y) return false;
    memcpy(x, s->pages[page]->x, sizeof(s->pages[page]->x));
    memcpy(y, s->pages[page]->y, sizeof(s->pages[page]->y)); return true;
}
void vcs_world_snapshot_roots(const struct vcs_world_snapshot *s, uint8_t state[32], uint8_t tuple[32], uint64_t *publication)
{
    if (!s)
        return;
    if (state)
        memcpy(state, s->state, 32);
    if (tuple)
        memcpy(tuple, s->tuple, 32);
    if (publication)
        *publication = s->publication;
}
bool vcs_world_epoch_pointer_lock_free(struct vcs_world_epoch *e)
{
    return e && atomic_is_lock_free(&e->active) && atomic_is_lock_free(&e->pending) && atomic_is_lock_free(&e->slots[0].readers) && atomic_is_lock_free(&e->slots[0].reserved);
}
#if defined(VCS_WORLD_EPOCH_TESTING) || defined(ZCL_TESTING)
void vcs_world_epoch_test_pause(bool enabled) { atomic_store(&test_pause, enabled); }
void vcs_world_epoch_test_pause_copy(bool enabled) { atomic_store(&test_copy_pause, enabled); }
bool vcs_world_epoch_test_copy_waiting(void) { return atomic_load(&test_copy_waiting); }
bool vcs_world_epoch_test_waiting(void) { return atomic_load(&test_waiting); }
void vcs_world_epoch_test_lock(struct vcs_world_epoch *e) { zcl_mutex_lock(&e->mutex); }
void vcs_world_epoch_test_unlock(struct vcs_world_epoch *e) { zcl_mutex_unlock(&e->mutex); }
#endif
