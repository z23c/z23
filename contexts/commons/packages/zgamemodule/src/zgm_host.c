/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "internal.h"
#include <string.h>

static bool outside(const struct zgm_host *h, struct zgm_range r)
{
    return h && h->slots && h->slot_cap >= 3 &&
        zgm_separate(r, ZGM_OBJECT(h)) &&
        zgm_separate(r, (struct zgm_range){h->slots, h->slot_cap * sizeof *h->slots}) &&
        zgm_separate(r, (struct zgm_range){h->state_a, h->state_cap}) &&
        zgm_separate(r, (struct zgm_range){h->state_b, h->state_cap});
}

enum zgm_status zgm_host_init(struct zgm_host *h, struct zgm_slot *slots,
    uint32_t n, void *a, void *b, size_t cap, const struct zgm_policy *p, void *ctx)
{
    size_t count = n;
    if (n < 3 || count > SIZE_MAX / sizeof *slots)
        return ZGM_ERR_STORAGE;
    struct zgm_range parts[] = {ZGM_OBJECT(h), {slots, count * sizeof *slots},
                                {a, cap}, {b, cap}, ZGM_OBJECT(p)};
    for (size_t i = 1; i < 5; ++i)
        for (size_t j = 0; j < i; ++j)
            if (!zgm_separate(parts[i], parts[j]))
                return ZGM_ERR_STORAGE;
    if (!p->max_state_bytes)
        return ZGM_ERR_INVALID;
    *h = (struct zgm_host){.slots = slots, .slot_cap = n, .state_a = a,
        .state_b = b, .state_cap = cap, .policy = *p, .user_ctx = ctx};
    for (size_t i = 0; i < count; ++i)
        slots[i] = (struct zgm_slot){0};
    return ZGM_OK;
}

static bool same_image(const struct zgm_manifest *m, const struct zgm_manifest *v)
{
    return m->abi_version == v->abi_version && m->module_id == v->module_id &&
        m->generation == v->generation && !memcmp(m->name, v->name, sizeof m->name) &&
        !memcmp(m->image_digest, v->image_digest, sizeof m->image_digest) &&
        m->capabilities == v->capabilities && m->state_bytes == v->state_bytes &&
        m->state_align == v->state_align && m->state_schema_hash == v->state_schema_hash &&
        m->state_schema_version == v->state_schema_version;
}

static bool verified(const struct zgm_manifest *m, const struct zgm_verdict *v)
{
    const struct zgm_vtable *a = &m->vtable, *b = &v->verified.vtable;
    return v->passed && v->generation == m->generation &&
        !memcmp(v->image_digest, m->image_digest, sizeof v->image_digest) &&
        same_image(m, &v->verified) && a->init_state == b->init_state &&
        a->step == b->step && a->migrate_state == b->migrate_state &&
        a->validate_invariants == b->validate_invariants && a->on_retire == b->on_retire;
}

static bool source_matches(const struct zgm_slot *s, const struct zgm_verdict *v)
{
    if (!s)
        return !v->live_bytes && !v->old_schema_ver && !v->old_schema_hash;
    return s->manifest.module_id == v->verified.module_id &&
        s->manifest.state_bytes == v->live_bytes &&
        s->manifest.state_schema_version == v->old_schema_ver &&
        s->manifest.state_schema_hash == v->old_schema_hash;
}

enum zgm_status zgm_host_stage(struct zgm_host *h, const struct zgm_manifest *m,
                               const struct zgm_verdict *v)
{
    if (!outside(h, ZGM_OBJECT(m)) || !outside(h, ZGM_OBJECT(v)))
        return ZGM_ERR_INVALID;
    if (!verified(m, v))
        return ZGM_ERR_UNVERIFIED;
    if (!source_matches(h->active, v) || m->generation <= h->highest_generation)
        return ZGM_ERR_STALE;
    if (h->staged)
        return ZGM_ERR_BUSY;
    void *dst = h->active && h->active->state == h->state_a ? h->state_b : h->state_a;
    enum zgm_status status = zgm_validate(m, &h->policy, dst, h->state_cap);
    if (status != ZGM_OK)
        return status;
    while (h->slots[h->next].phase != ZGM_EMPTY)
        h->next = (h->next + 1) % h->slot_cap;
    h->staged = &h->slots[h->next];
    h->next = (h->next + 1) % h->slot_cap;
    *h->staged = (struct zgm_slot){.manifest = *m, .phase = ZGM_STAGED, .state = dst};
    h->seed = v->seed;
    return ZGM_OK;
}

static void drain(struct zgm_host *h)
{
    struct zgm_slot *s = h->previous;
    if (!s || s->readers || !h->has_completion || h->completed_frame < s->retire_fence)
        return;
    if (s->manifest.vtable.on_retire)
        s->manifest.vtable.on_retire(s->manifest.generation, h->user_ctx);
    *s = (struct zgm_slot){0};
    h->previous = NULL;
    h->can_rollback = false;
}

enum zgm_status zgm_host_acquire(struct zgm_host *h, const struct zgm_slot **out)
{
    if (!outside(h, ZGM_OBJECT(out)) || !h->active)
        return ZGM_ERR_INVALID;
    if (h->active->readers == UINT32_MAX)
        return ZGM_ERR_BUSY;
    ++h->active->readers;
    *out = h->active;
    return ZGM_OK;
}

enum zgm_status zgm_host_release(struct zgm_host *h, const struct zgm_slot *s)
{
    if (!h || !s || (s != h->active && s != h->previous) || !s->readers)
        return ZGM_ERR_INVALID;
    struct zgm_slot *held = s == h->active ? h->active : h->previous;
    --held->readers;
    drain(h);
    return ZGM_OK;
}

enum zgm_status zgm_host_advance_fence(struct zgm_host *h, uint64_t frame)
{
    if (!h || !h->slots)
        return ZGM_ERR_INVALID;
    if (h->has_completion && frame < h->completed_frame)
        return ZGM_ERR_FRAME;
    h->has_completion = true;
    h->completed_frame = frame;
    drain(h);
    return ZGM_OK;
}

static bool boundary(const struct zgm_host *h, uint64_t frame)
{
    return (!h->active || frame > h->last_frame) &&
           (!h->has_completion || frame > h->completed_frame);
}

static void publish(struct zgm_host *h, struct zgm_slot *next, uint64_t frame,
                    bool rollback, struct zgm_deploy_receipt *out)
{
    h->previous = h->active;
    if (h->previous) {
        h->previous->phase = ZGM_RETIRING;
        h->previous->retire_fence = frame;
    }
    next->phase = ZGM_ACTIVE;
    next->retire_fence = 0;
    h->active = next;
    h->last_frame = frame;
    h->can_rollback = !rollback && h->previous;
    *out = h->timings;
    out->rolled_back = rollback;
    out->digest = zgm_receipt_digest(out);
    h->timings = (struct zgm_deploy_receipt){0};
}

enum zgm_status zgm_host_commit_frame(struct zgm_host *h, uint64_t frame,
                                      struct zgm_deploy_receipt *out)
{
    if (!outside(h, ZGM_OBJECT(out)) || !h->staged)
        return ZGM_ERR_INVALID;
    if (!boundary(h, frame))
        return ZGM_ERR_FRAME;
    if (h->previous)
        return ZGM_ERR_BUSY;
    struct zgm_slot *s = h->staged, *old = h->active;
    const struct zgm_manifest *m = old ? &old->manifest : NULL;
    enum zgm_status status = zgm_prepare(&s->manifest, s->state, old ? old->state : NULL,
        m ? m->state_bytes : 0, m ? m->state_schema_version : 0,
        m ? m->state_schema_hash : 0, h->seed);
    if (status != ZGM_OK) {
        *s = (struct zgm_slot){0};
        h->staged = NULL;
        return status;
    }
    h->highest_generation = s->manifest.generation;
    h->staged = NULL;
    publish(h, s, frame, false, out);
    return ZGM_OK;
}

enum zgm_status zgm_host_rollback(struct zgm_host *h, uint64_t frame,
                                  struct zgm_deploy_receipt *out)
{
    if (!outside(h, ZGM_OBJECT(out)) || !h->can_rollback)
        return ZGM_ERR_INVALID;
    if (!boundary(h, frame) || frame - h->last_frame != 1)
        return ZGM_ERR_FRAME;
    if (h->staged) {
        *h->staged = (struct zgm_slot){0};
        h->staged = NULL;
    }
    publish(h, h->previous, frame, true, out);
    return ZGM_OK;
}
