/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "internal.h"
#include <string.h>

static bool allowed(const struct zgm_policy *p, uint64_t caps)
{
    const uint64_t known = ZGM_CAP_SIM | ZGM_CAP_RENDER | ZGM_CAP_AUDIO |
        ZGM_CAP_UI | ZGM_CAP_PIP_DM | ZGM_CAP_TRUSTED_INPROC;
    return !(caps & ~(known & p->allowed_capabilities)) &&
           (!p->require_trusted_inproc || (caps & ZGM_CAP_TRUSTED_INPROC));
}

static bool fits(const struct zgm_manifest *m, const struct zgm_policy *p,
                 void *dst, size_t cap)
{
    size_t align = m->state_align;
    return align && !(align & (align - 1)) && !((uintptr_t)dst % align) &&
           m->state_bytes && m->state_bytes <= cap && m->state_bytes <= p->max_state_bytes;
}

enum zgm_status zgm_validate(const struct zgm_manifest *m, const struct zgm_policy *p,
                             void *dst, size_t cap)
{
    if (m->abi_version != ZGM_ABI_VERSION)
        return ZGM_ERR_ABI;
    if (!m->generation || !m->module_id || !m->name[0] ||
        !memchr(m->name, 0, sizeof m->name) || !m->vtable.init_state ||
        !m->vtable.step || !m->vtable.validate_invariants)
        return ZGM_ERR_INVALID;
    struct zcontract_asset_id id;
    memcpy(id.sha3_256, m->image_digest, sizeof id.sha3_256);
    if (zcontract_asset_id_is_zero(&id))
        return ZGM_ERR_DIGEST;
    if (!allowed(p, m->capabilities))
        return ZGM_ERR_CAPABILITY;
    if (!fits(m, p, dst, cap))
        return ZGM_ERR_STORAGE;
    return ZGM_OK;
}

enum zgm_status zgm_prepare(const struct zgm_manifest *m, void *dst, const void *src,
                            size_t bytes, uint32_t version, uint64_t hash, uint64_t seed)
{
    if (!src) {
        if (!m->vtable.init_state(dst, m->state_bytes, seed))
            return ZGM_ERR_MIGRATE_FAILED;
    } else if (version == m->state_schema_version && hash == m->state_schema_hash &&
               bytes == m->state_bytes) {
        memcpy(dst, src, bytes);
    } else {
        if (!m->vtable.migrate_state)
            return ZGM_ERR_SCHEMA;
        if (!m->vtable.migrate_state(version, hash, src, bytes, dst, m->state_bytes))
            return ZGM_ERR_MIGRATE_FAILED;
    }
    return m->vtable.validate_invariants(dst, m->state_bytes) ? ZGM_OK : ZGM_ERR_INVARIANT;
}

static bool valid_timing(const struct zgm_replay *r)
{
    return zcontract_si_finite_dt(r->dt) && r->now_us && r->max_frame_budget_us;
}

static bool replay_safe(const struct zgm_replay *r, struct zgm_range dst,
                        struct zgm_range result)
{
    if (!r->count || r->count > SIZE_MAX / sizeof *r->frames)
        return false;
    struct zgm_range frames = {r->frames, r->count * sizeof *r->frames};
    if (!zgm_separate(dst, frames) || !zgm_separate(result, frames))
        return false;
    for (size_t i = 0; i < r->count; ++i) {
        struct zgm_range input = {r->frames[i].input, r->frames[i].input_bytes};
        if (input.size && (!zgm_separate(dst, input) || !zgm_separate(result, input)))
            return false;
    }
    return true;
}

static enum zgm_status simulate(const struct zgm_manifest *m, void *dst,
                                const struct zgm_replay *r, uint64_t *digest)
{
    struct zcontract_digest d;
    zcontract_digest_init(&d);
    for (size_t i = 0; i < r->count; ++i) {
        const struct zgm_frame *f = &r->frames[i];
        uint64_t start = r->now_us(r->ctx), frame = 0;
        if (!m->vtable.step(dst, m->state_bytes, f->input, f->input_bytes, r->dt, &frame))
            return ZGM_ERR_STEP_FAILED;
        if (!m->vtable.validate_invariants(dst, m->state_bytes))
            return ZGM_ERR_INVARIANT;
        uint64_t end = r->now_us(r->ctx);
        if (end < start || end - start > r->max_frame_budget_us)
            return ZGM_ERR_BUDGET;
        zgm_fold(&d, frame);
    }
    *digest = zcontract_digest_finish(&d);
    return ZGM_OK;
}

enum zgm_status zgm_shadow_verify(const struct zgm_manifest *m, void *buf, size_t cap,
    const void *live, size_t bytes, uint32_t version, uint64_t hash,
    const struct zgm_replay *r, const struct zgm_policy *p, struct zgm_verdict *out)
{
    struct zgm_range dst = {buf, cap}, result = ZGM_OBJECT(out);
    struct zgm_range inputs[] = {ZGM_OBJECT(m), ZGM_OBJECT(r), ZGM_OBJECT(p), {live, bytes}};
    if (!zgm_separate(dst, result) || (!live && (bytes || version || hash)))
        return ZGM_ERR_INVALID;
    for (size_t i = 0; i < (live ? 4u : 3u); ++i)
        if (!zgm_separate(dst, inputs[i]) || !zgm_separate(result, inputs[i]))
            return ZGM_ERR_STORAGE;
    if (!replay_safe(r, dst, result))
        return ZGM_ERR_INVALID;
    *out = (struct zgm_verdict){0};
    if (!valid_timing(r))
        return ZGM_ERR_INVALID;
    enum zgm_status status = zgm_validate(m, p, buf, cap);
    if (status == ZGM_OK)
        status = zgm_prepare(m, buf, live, bytes, version, hash, r->seed);
    if (status == ZGM_OK)
        status = simulate(m, buf, r, &out->shadow_digest);
    if (status != ZGM_OK)
        return status;
    out->verified = *m;
    out->generation = m->generation;
    memcpy(out->image_digest, m->image_digest, sizeof out->image_digest);
    out->old_schema_ver = version;
    out->old_schema_hash = hash;
    out->live_bytes = bytes;
    out->seed = r->seed;
    out->passed = true;
    return ZGM_OK;
}
