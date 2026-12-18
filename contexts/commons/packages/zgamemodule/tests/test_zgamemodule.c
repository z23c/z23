/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#undef NDEBUG
#include <assert.h>
#include <math.h>
#include <string.h>
#include <zgamemodule/zgamemodule.h>

struct player { uint64_t position; };
struct upgraded { struct player player; uint64_t score; };
union state { struct player old; struct upgraded current; };
struct fixture {
    struct zgm_host host;
    struct zgm_slot slots[3];
    union state a, b;
    unsigned retired[4];
};

static const struct zgm_policy policy = {ZGM_CAP_SIM | ZGM_CAP_TRUSTED_INPROC,
                                         true, sizeof(union state)};
static const uint8_t move = 1;
static struct zgm_frame frames[120];
static uint64_t tick(void *ctx)
{
    return (*(uint64_t *)ctx)++;
}

static uint64_t slow_tick(void *ctx)
{
    return 2 * tick(ctx);
}

static bool init(void *dst, size_t n, uint64_t seed)
{
    memset(dst, 0, n);
    memcpy(dst, &seed, sizeof seed);
    return true;
}

static bool migrate(uint32_t version, uint64_t hash, const void *src,
                    size_t bytes, void *dst, size_t n)
{
    if (version != 1 || hash != 11 || bytes != sizeof(struct player) ||
        n != sizeof(struct upgraded))
        return false;
    struct upgraded player = {.score = 42};
    memcpy(&player.player, src, bytes);
    memcpy(dst, &player, n);
    return player.player.position != 999;
}

static bool step(void *dst, size_t n, const void *input, size_t bytes,
                 double dt, uint64_t *digest)
{
    if (n < sizeof *digest || bytes != 1 || dt != 1.0 / 60)
        return false;
    memcpy(digest, dst, sizeof *digest);
    *digest += *(const uint8_t *)input;
    memcpy(dst, digest, sizeof *digest);
    return true;
}

static bool valid(const void *src, size_t n)
{
    uint64_t position;
    memcpy(&position, src, sizeof position);
    return n >= sizeof position && position < 1000;
}

static bool mutant(void *dst, size_t n, const void *input, size_t bytes,
                   double dt, uint64_t *digest)
{
    if (!step(dst, n, input, bytes, dt, digest))
        return false;
    if (*digest == 47)
        memset(dst, 255, n);
    return true;
}

static void retire(uint64_t generation, void *ctx)
{
    assert(generation < 4);
    ++((unsigned *)ctx)[generation];
}

static struct zgm_manifest module(uint64_t gen)
{
    return (struct zgm_manifest){
        .abi_version = ZGM_ABI_VERSION, .module_id = 7, .name = "player",
        .generation = gen, .image_digest = {(uint8_t)gen},
        .capabilities = policy.allowed_capabilities,
        .state_schema_version = gen == 1 ? 1 : 2,
        .state_schema_hash = gen == 1 ? 11 : 22,
        .state_bytes = gen == 1 ? sizeof(struct player) : sizeof(struct upgraded),
        .state_align = alignof(union state),
        .vtable = {init, gen == 1 ? NULL : migrate, step, valid, retire}
    };
}

static enum zgm_status verify(struct zgm_host *h, const struct zgm_manifest *m,
                              struct zgm_verdict *out)
{
    union state shadow;
    uint64_t clock = 0;
    struct zgm_replay r = {frames, 120, 1.0 / 60, 0, 1, tick, &clock};
    const struct zgm_slot *s = h->active;
    return zgm_shadow_verify(m, &shadow, sizeof shadow, s ? s->state : NULL,
        s ? s->manifest.state_bytes : 0, s ? s->manifest.state_schema_version : 0,
        s ? s->manifest.state_schema_hash : 0, &r, &policy, out);
}

static void reject(struct fixture *f)
{
    struct fixture saved;
    memcpy(&saved, f, sizeof saved);
    struct zgm_host *h = &f->host;
    struct zgm_manifest m = module(3);
    struct zgm_verdict v;
    m.state_schema_hash++;
    m.vtable.migrate_state = NULL;
    assert(verify(h, &m, &v) == ZGM_ERR_SCHEMA);
    assert(!v.passed && !memcmp(&saved, f, sizeof saved));
    m.vtable.migrate_state = migrate;
    assert(verify(h, &m, &v) == ZGM_ERR_MIGRATE_FAILED);
    assert(!memcmp(&saved, f, sizeof saved));
    m = module(3);
    m.vtable.step = mutant;
    assert(verify(h, &m, &v) == ZGM_ERR_INVARIANT);
    assert(!memcmp(&saved, f, sizeof saved));
    m = module(3);
    m.capabilities |= ZGM_CAP_AUDIO;
    assert(verify(h, &m, &v) == ZGM_ERR_CAPABILITY);
    assert(!memcmp(&saved, f, sizeof saved));
    m = module(3);
    assert(verify(h, &m, &v) == ZGM_OK);
    v.image_digest[0]++;
    assert(zgm_host_stage(h, &m, &v) == ZGM_ERR_UNVERIFIED);
    assert(!memcmp(&saved, f, sizeof saved));
    v.image_digest[0]--;
    m.vtable.step = mutant;
    assert(zgm_host_stage(h, &m, &v) == ZGM_ERR_UNVERIFIED);
    assert(!memcmp(&saved, f, sizeof saved));
}

static void deploy(struct zgm_host *h, uint64_t gen, uint64_t frame)
{
    struct zgm_manifest m = module(gen);
    struct zgm_verdict v;
    assert(verify(h, &m, &v) == ZGM_OK);
    if (gen > 1)
        assert(v.shadow_digest == UINT64_C(0x20572a866b03acad));
    assert(zgm_host_stage(h, &m, &v) == ZGM_OK);
    struct zgm_deploy_receipt receipt;
    h->timings.compile_us = 100;
    assert(zgm_host_commit_frame(h, frame, &receipt) == ZGM_OK);
    assert(!receipt.rolled_back && receipt.compile_us == 100);
    assert(receipt.digest == zgm_receipt_digest(&receipt));
    assert(h->active->manifest.generation == gen);
}

static void failed_commit(void)
{
    struct fixture f = {0};
    struct zgm_host *h = &f.host;
    assert(zgm_host_init(h, f.slots, 3, &f.a, &f.b, sizeof f.a, &policy, f.retired) == ZGM_OK);
    deploy(h, 1, 0);
    struct zgm_manifest m = module(2);
    struct zgm_verdict v;
    assert(verify(h, &m, &v) == ZGM_OK);
    assert(zgm_host_stage(h, &m, &v) == ZGM_OK);
    f.a.old.position = 999;
    struct zgm_deploy_receipt receipt = {.compile_us = 10};
    assert(zgm_host_commit_frame(h, 1, &receipt) == ZGM_ERR_MIGRATE_FAILED);
    assert(receipt.compile_us == 10 && !h->staged && !h->previous);
    assert(h->active->state == &f.a && f.a.old.position == 999);
    assert(h->active->manifest.generation == 1 && !h->last_frame);
}

static void pending_swap(struct fixture *f)
{
    struct zgm_manifest m = module(3);
    struct zgm_verdict v;
    struct zgm_host *h = &f->host;
    assert(verify(h, &m, &v) == ZGM_OK);
    assert(zgm_host_stage(h, &m, &v) == ZGM_OK);
    struct fixture saved;
    memcpy(&saved, f, sizeof saved);
    struct zgm_deploy_receipt receipt;
    assert(zgm_host_commit_frame(h, 32, &receipt) == ZGM_ERR_BUSY);
    assert(!memcmp(f, &saved, sizeof saved));
}

static void lifecycle(void)
{
    struct fixture f = {0};
    struct zgm_host *h = &f.host;
    assert(zgm_host_init(h, f.slots, 3, &f.a, &f.b, sizeof f.a, &policy, f.retired) == ZGM_OK);
    deploy(h, 1, 0);
    for (unsigned i = 0; i < 30; ++i) {
        uint64_t digest;
        assert(h->active->manifest.vtable.step(h->active->state, sizeof f.a.old,
                                               &move, 1, 1.0 / 60, &digest));
        assert(digest == i + 1);
    }
    union state snapshot = f.a;
    deploy(h, 2, 31);
    assert(f.b.current.player.position == 30 && f.b.current.score == 42);
    assert(h->previous->phase == ZGM_RETIRING && h->previous->retire_fence == 31);
    reject(&f);
    pending_swap(&f);
    assert(zgm_host_advance_fence(h, 30) == ZGM_OK && !f.retired[1]);
    f.b.current.player.position++;
    struct zgm_deploy_receipt receipt;
    assert(zgm_host_rollback(h, 32, &receipt) == ZGM_OK && receipt.rolled_back);
    assert(!h->staged);
    assert(h->active->manifest.generation == 1);
    assert(!memcmp(h->active->state, &snapshot, sizeof snapshot));
    assert(zgm_host_advance_fence(h, 31) == ZGM_OK && !f.retired[2]);
    assert(zgm_host_advance_fence(h, 32) == ZGM_OK && f.retired[2] == 1);
    const struct zgm_slot *reader;
    assert(zgm_host_acquire(h, &reader) == ZGM_OK);
    deploy(h, 3, 33);
    assert(zgm_host_advance_fence(h, 33) == ZGM_OK && !f.retired[1]);
    assert(zgm_host_release(h, reader) == ZGM_OK && f.retired[1] == 1);
    assert(zgm_host_advance_fence(h, 33) == ZGM_OK && f.retired[1] == 1);
    assert(zgm_host_rollback(h, 34, &receipt) != ZGM_OK);
}

static void bounds(void)
{
    union state live = {0}, shadow;
    struct zgm_manifest m = module(1);
    uint64_t clock = 0;
    struct zgm_replay r = {frames, 1, NAN, 0, 1, tick, &clock};
    struct zgm_verdict v;
    assert(zgm_shadow_verify(&m, &shadow, sizeof shadow, NULL, 0, 0, 0,
                             &r, &policy, &v) == ZGM_ERR_INVALID);
    r.dt = 1.0 / 60;
    r.now_us = slow_tick;
    assert(zgm_shadow_verify(&m, &shadow, sizeof shadow, NULL, 0, 0, 0,
                             &r, &policy, &v) == ZGM_ERR_BUDGET);
    r.now_us = tick;
    const struct zgm_frame empty = {0};
    r.frames = &empty;
    assert(zgm_shadow_verify(&m, &shadow, sizeof shadow, NULL, 0, 0, 0,
                             &r, &policy, &v) == ZGM_ERR_STEP_FAILED);
    r.frames = frames;
    assert(zgm_shadow_verify(&m, (char *)&live + 1, 8, &live, 8, 1, 11,
                             &r, &policy, &v) == ZGM_ERR_STORAGE);
    r.count = SIZE_MAX;
    assert(zgm_shadow_verify(&m, &shadow, sizeof shadow, NULL, 0, 0, 0,
                             &r, &policy, &v) == ZGM_ERR_INVALID);
    struct zgm_host h = {0};
    assert(verify(&h, NULL, &v) != ZGM_OK);
    m.state_align = 3;
    assert(verify(&h, &m, &v) == ZGM_ERR_STORAGE);
    m = module(1);
    m.image_digest[0] = 0;
    assert(verify(&h, &m, &v) == ZGM_ERR_DIGEST);
    m = module(1);
    m.abi_version++;
    assert(verify(&h, &m, &v) == ZGM_ERR_ABI);
}

static void telemetry(void)
{
    struct zgm_deploy_receipt base = {1, 100, 3, 4, 5, 6, 7, 0, false, 0};
    struct zgm_deploy_receipt cur = base;
    uint32_t flags;
    cur.compile_us = 120;
    assert(zgm_check_latency_regression(&base, &cur, 1.20, &flags) == ZGM_OK && !flags);
    cur.compile_us++;
    cur.dropped_frames++;
    assert(zgm_check_latency_regression(&base, &cur, 1.20, &flags) == ZGM_OK);
    assert(flags == (ZGM_REG_COMPILE | ZGM_REG_DROPPED));
    assert(zgm_receipt_digest(&cur) == UINT64_C(0x0298f1835d93afad));
    assert(zgm_check_latency_regression(&base, &cur, INFINITY, &flags) == ZGM_ERR_INVALID);
}

int main(void)
{
    for (unsigned i = 0; i < 120; ++i)
        frames[i] = (struct zgm_frame){&move, 1};
    lifecycle();
    failed_commit();
    bounds();
    telemetry();
    return 0;
}
