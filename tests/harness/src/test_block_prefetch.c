/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * test_block_prefetch — lifecycle, bounded memory, miss-path fail-safety, and a
 * page-cache warming micro-benchmark for the block-body read-ahead worker
 * (storage/block_prefetch.h).
 *
 * The worker is decoupled from chain state via cursor/pos callbacks, so these
 * tests drive it with a synthetic blk*.dat file and a fixed height->position
 * map — no main_state, no reducer.
 *
 * Freshly-written blocks are ALREADY resident in the page cache, so the worker
 * takes the RWF_NOWAIT "hit" path and never issues a warming read. To exercise
 * the cold warm+LRU path the tests first evict the file (posix_fadvise
 * DONTNEED). A tmpfs/ramdisk cannot evict, so cold-path assertions (a page
 * transitioning cold→resident, a non-empty LRU) are guarded on the environment
 * actually demonstrating a cold page; the lifecycle, "window processed", and
 * bounded-memory-invariant assertions are FS-agnostic and always run. */

#define _GNU_SOURCE
#include "test/test_core.h"

#include "chain/chainparams.h"
#include "core/serialize.h"
#include "storage/block_prefetch.h"
#include "storage/disk_block_io.h"
#include "primitives/block.h"
#include "primitives/transaction.h"
#include "json/json.h"
#include "platform/time_compat.h"
#include "platform/file_advice.h"
#include "platform/os_proc.h"
#include "util/mem_pressure.h"

#include <errno.h>
#include <fcntl.h>
#include <string.h>
#include <stdatomic.h>
#include <sys/stat.h>
#if defined(_WIN32)
#include <direct.h>
#include <process.h>
#else
#include <sys/uio.h>
#include <unistd.h>
#endif

static int bpt_pid(void)
{
#if defined(_WIN32)
    return _getpid();
#else
    return (int)getpid();
#endif
}

static void bpt_mkdir(const char *path)
{
#if defined(_WIN32)
    (void)_mkdir(path);
#else
    (void)mkdir(path, 0755);
#endif
}

#define BPT_NBLOCKS 12

static void bpt_make_dir(char *buf, size_t len)
{
    snprintf(buf, len, "./test-tmp/%d_block_prefetch", (int)getpid());
    mkdir("./test-tmp", 0755);
    mkdir(buf, 0755);
    char blocks[512];
    snprintf(blocks, sizeof(blocks), "%s/blocks", buf);
    mkdir(blocks, 0755);
}

static void bpt_cleanup(const char *dir)
{
    char cmd[512];
    snprintf(cmd, sizeof(cmd), "rm -rf %s", dir);
     TEST_DISCARD(system(cmd));
}

/* Write one small block; record its payload position. */
static bool bpt_write_block(const char *datadir, struct disk_block_pos *pos,
                            uint32_t ntime)
{
    struct block b;
    block_init(&b);
    b.header.nVersion = 4;
    b.header.nTime = ntime;
    b.header.nBits = 0x2000ffff;
    b.num_vtx = 1;
    b.vtx = calloc(1, sizeof(struct transaction)); // raw-alloc-ok:test-fixture
    transaction_init(&b.vtx[0]);
    transaction_alloc(&b.vtx[0], 1, 1);
    b.vtx[0].vin[0].sequence = 0xffffffff;
    b.vtx[0].vout[0].value = 10 * COIN;
    unsigned char msg_start[4] = {0x24, 0xe9, 0x27, 0x64};
    bool ok = write_block_to_disk(&b, pos, datadir, msg_start);
    block_free(&b);
    return ok;
}

/* Evict the blk file holding `pos` from the page cache. Best-effort: a tmpfs
 * ignores DONTNEED. Returns true if the syscalls succeeded (not that pages were
 * actually dropped). */
static bool bpt_evict(const char *datadir, const struct disk_block_pos *pos)
{
    char path[512];
    get_block_pos_filename(path, sizeof(path), datadir, pos, "blk");
    int fd = open(path, O_RDONLY);
    if (fd < 0)
        return false;
    struct stat st;
    bool ok = (fstat(fd, &st) == 0) &&
              (platform_file_advise_dontneed(fd, st.st_size) == 0);
    close(fd);
    return ok;
}

/* ── Synthetic callback context ─────────────────────────────────────────── */
struct bpt_ctx {
    struct disk_block_pos pos[BPT_NBLOCKS];
    int  n;
    _Atomic int32_t cursor;    /* fold height the worker sees */
    int  gap_at;               /* height index pos_fn refuses (-1 = none) */
    int  bad_file_at;          /* height index resolved to a missing file (-1) */
};

static bool bpt_cursor(void *user, int32_t *out_height)
{
    struct bpt_ctx *c = user;
    *out_height = atomic_load(&c->cursor);
    return true;
}

/* Map height h (1..n) to recorded pos[h-1]. Height 0 or > n is a gap. */
static bool bpt_pos(void *user, int32_t height, struct disk_block_pos *out)
{
    struct bpt_ctx *c = user;
    int idx = height - 1;
    if (idx < 0 || idx >= c->n)
        return false;
    if (idx == c->gap_at)
        return false;
    *out = c->pos[idx];
    if (idx == c->bad_file_at)
        out->nFile = 4242;     /* blk04242.dat does not exist */
    return true;
}

/* Poll warmed+hits (the "window processed" signal) until >= want. */
static bool bpt_wait_processed(uint64_t want, int timeout_ms)
{
    int64_t deadline = platform_time_monotonic_us() + (int64_t)timeout_ms * 1000;
    for (;;) {
        uint64_t processed = block_prefetch_warmed() + block_prefetch_warm_hits();
        if (processed >= want)
            return true;
        if (platform_time_monotonic_us() >= deadline)
            return false;
        struct timespec ts = { .tv_sec = 0, .tv_nsec = 2 * 1000000L };
        nanosleep(&ts, NULL);
    }
}

/* preadv2(RWF_NOWAIT) residency probe of one block payload:
 *   1 = resident, 0 = not resident (EAGAIN), -1 = probe unusable here. */
static int bpt_probe_resident(const char *datadir,
                              const struct disk_block_pos *pos)
{
#if defined(__linux__) && defined(RWF_NOWAIT)
    char path[512];
    get_block_pos_filename(path, sizeof(path), datadir, pos, "blk");
    int fd = open(path, O_RDONLY);
    if (fd < 0)
        return -1;
    uint8_t buf[64];
    struct iovec iov = { .iov_base = buf, .iov_len = sizeof(buf) };
    ssize_t n = preadv2(fd, &iov, 1, (off_t)pos->nPos, RWF_NOWAIT);
    int rc;
    if (n > 0)                     /* first page served without blocking */
        rc = 1;
    else if (n < 0 && errno == EAGAIN)
        rc = 0;                    /* first page not resident */
    else
        rc = -1;                   /* n == 0 (EOF) or other — inconclusive */
    close(fd);
    return rc;
#else
    (void)datadir; (void)pos;
    return -1;
#endif
}

static struct block_prefetch_config bpt_cfg(size_t budget)
{
    struct block_prefetch_config cfg;
    block_prefetch_config_default(&cfg);
    cfg.enabled = true;
    cfg.lead = 1;                 /* warm starting at cursor+1 → heights 1..n */
    cfg.window = BPT_NBLOCKS;
    cfg.max_bytes = budget;
    return cfg;
}

/* ── Test: disabled config is a benign no-op ────────────────────────────── */
static int t_disabled_noop(void)
{
    int failures = 0;
    block_prefetch_stop();        /* defensive: clear any leaked worker */
    char dir[256];
    bpt_make_dir(dir, sizeof(dir));
    struct bpt_ctx ctx = {0};
    struct block_prefetch_config cfg;
    block_prefetch_config_default(&cfg);

    TEST_CASE("disabled config: start is a no-op, nothing runs") {
        ASSERT(cfg.enabled == false);           /* default OFF */
        ASSERT(cfg.max_bytes == 16u * 1024u * 1024u);
        bool ok = block_prefetch_start(dir, &cfg, bpt_cursor, &ctx,
                                       bpt_pos, &ctx);
        ASSERT(ok);                              /* benign success */
        ASSERT(block_prefetch_running() == false);
        block_prefetch_stop();                   /* safe without a start */
    } TEST_END

    bpt_cleanup(dir);
    return failures;
}

/* ── Test: lifecycle + supervised child + window processed ──────────────── */
static int t_lifecycle(void)
{
    int failures = 0;
    block_prefetch_stop();
    char dir[256];
    bpt_make_dir(dir, sizeof(dir));
    struct bpt_ctx ctx = {0};
    ctx.gap_at = -1;
    ctx.bad_file_at = -1;

    TEST_CASE("lifecycle: worker processes the window, dumper shows supervised") {
        for (int i = 0; i < BPT_NBLOCKS; i++)
            ASSERT(bpt_write_block(dir, &ctx.pos[i], 1000 + i));
        ctx.n = BPT_NBLOCKS;
        atomic_store(&ctx.cursor, 0);

        struct block_prefetch_config cfg = bpt_cfg(4u * 1024u * 1024u);
        ASSERT(block_prefetch_start(dir, &cfg, bpt_cursor, &ctx, bpt_pos, &ctx));
        ASSERT(block_prefetch_running());

        /* Every non-cursor height (1..n) is processed — either warmed (cold) or
         * a residency hit (already cached). Both count as "processed". */
        ASSERT(bpt_wait_processed((uint64_t)BPT_NBLOCKS, 30000));

        struct json_value v;
        json_init(&v);
        ASSERT(block_prefetch_dump_state_json(&v, NULL));
        const struct json_value *sup = json_get(&v, "supervised");
        const struct json_value *cid = json_get(&v, "supervisor_child_id");
        const struct json_value *run = json_get(&v, "running");
        const struct json_value *passes = json_get(&v, "passes");
        ASSERT(sup && json_get_bool(sup) == true);
        ASSERT(cid && json_get_int(cid) >= 0);
        ASSERT(run && json_get_bool(run) == true);
        ASSERT(passes && json_get_int(passes) >= 1);
        json_free(&v);

        block_prefetch_stop();
        ASSERT(block_prefetch_running() == false);
        block_prefetch_stop();                     /* second stop is safe */
        ASSERT(block_prefetch_lru_count() == 0);   /* LRU cleared on stop */
    } TEST_END

    bpt_cleanup(dir);
    return failures;
}

/* ── Test: bounded memory — LRU never exceeds the byte budget ────────────── */
static int t_bounded_memory(void)
{
    int failures = 0;
    block_prefetch_stop();
    char dir[256];
    bpt_make_dir(dir, sizeof(dir));
    struct bpt_ctx ctx = {0};
    ctx.gap_at = -1;
    ctx.bad_file_at = -1;

    TEST_CASE("bounded memory: LRU bytes stay within the configured budget") {
        for (int i = 0; i < BPT_NBLOCKS; i++)
            ASSERT(bpt_write_block(dir, &ctx.pos[i], 2000 + i));
        ctx.n = BPT_NBLOCKS;
        atomic_store(&ctx.cursor, 0);

        /* force_warm skips the residency probe and always warms + LRU-retains,
         * so the warm/LRU/bounded path is exercised deterministically without
         * depending on the page cache actually being cold (this sandbox's tiny
         * single-page file + kernel readahead makes eviction unreliable). */
        const size_t budget = 1024; /* tiny — forces eviction across n blocks */
        struct block_prefetch_config cfg = bpt_cfg(budget);
        cfg.force_warm = true;
        ASSERT(block_prefetch_start(dir, &cfg, bpt_cursor, &ctx, bpt_pos, &ctx));

        /* Every height is warmed (no probe short-circuit). */
        ASSERT(bpt_wait_processed((uint64_t)BPT_NBLOCKS, 30000));
        ASSERT(block_prefetch_warmed() >= (uint64_t)BPT_NBLOCKS);

        /* The bounded-byte invariant holds on every re-pass while the worker
         * keeps warming + evicting. */
        for (int i = 0; i < 30; i++) {
            ASSERT(block_prefetch_lru_bytes() <= budget);
            struct timespec ts = { .tv_sec = 0, .tv_nsec = 1 * 1000000L };
            nanosleep(&ts, NULL); /* real-clock: pre-existing bounded poll loop, seeded when check_no_real_clock_test_deadline.sh was introduced */
        }
        ASSERT(block_prefetch_lru_count() >= 1); /* at least one body retained */
        ASSERT(block_prefetch_lru_bytes() <= budget);

        block_prefetch_stop();
    } TEST_END

    bpt_cleanup(dir);
    return failures;
}

/* ── Test: miss-path fail-safety — gaps and missing files never crash ────── */
static int t_misspath_failsafe(void)
{
    int failures = 0;
    block_prefetch_stop();
    char dir[256];
    bpt_make_dir(dir, sizeof(dir));
    struct bpt_ctx ctx = {0};

    TEST_CASE("miss path: a resolve gap + a missing file degrade to no-ops") {
        for (int i = 0; i < BPT_NBLOCKS; i++)
            ASSERT(bpt_write_block(dir, &ctx.pos[i], 3000 + i));
        ctx.n = BPT_NBLOCKS;
        ctx.gap_at = 5;               /* height 6 (idx 5) refuses resolution */
        ctx.bad_file_at = 2;          /* height 3 (idx 2) → missing file */
        atomic_store(&ctx.cursor, 0);

        struct block_prefetch_config cfg = bpt_cfg(4u * 1024u * 1024u);
        ASSERT(block_prefetch_start(dir, &cfg, bpt_cursor, &ctx, bpt_pos, &ctx));

        /* The worker resolves 1,2 (idx 0,1), hits the missing file at idx 2
         * (a read_fail no-op), continues to 3,4,5, then the resolve gap at
         * idx 5 stops the pass. No crash; the worker stays alive. */
        struct timespec ts = { .tv_sec = 0, .tv_nsec = 300 * 1000000L };
        nanosleep(&ts, NULL);
        ASSERT(block_prefetch_running());

        struct json_value v;
        json_init(&v);
        ASSERT(block_prefetch_dump_state_json(&v, NULL));
        const struct json_value *gaps = json_get(&v, "resolve_gaps");
        const struct json_value *rfails = json_get(&v, "read_fails");
        ASSERT(gaps && json_get_int(gaps) >= 1);
        ASSERT(rfails && json_get_int(rfails) >= 1);
        json_free(&v);

        block_prefetch_stop();
    } TEST_END

    bpt_cleanup(dir);
    return failures;
}

/* ── Test: page-cache warming micro-benchmark ───────────────────────────── */
static int t_warm_microbench(void)
{
    int failures = 0;
    block_prefetch_stop();
    char dir[256];
    bpt_make_dir(dir, sizeof(dir));
    struct bpt_ctx ctx = {0};
    ctx.gap_at = -1;
    ctx.bad_file_at = -1;

    TEST_CASE("microbench: worker makes a cold page resident (env-guarded)") {
        for (int i = 0; i < BPT_NBLOCKS; i++)
            ASSERT(bpt_write_block(dir, &ctx.pos[i], 4000 + i));
        ctx.n = BPT_NBLOCKS;

        bpt_evict(dir, &ctx.pos[0]);
        int cold = bpt_probe_resident(dir, &ctx.pos[BPT_NBLOCKS - 1]);
        if (cold != 0)
            printf("(env cannot evict: cold-probe=%d — residency assertion "
                   "skipped) ", cold);

        /* Informational cold direct-read latency (also re-warms this one). */
        int64_t t0 = platform_time_monotonic_us();
        struct block cb;
        block_init(&cb);
        (void)read_block_from_disk_pread(&cb, &ctx.pos[BPT_NBLOCKS - 1], dir);
        block_free(&cb);
        int64_t cold_us = platform_time_monotonic_us() - t0;

        /* Re-evict so the WORKER is what warms the measured block. */
        bpt_evict(dir, &ctx.pos[0]);
        int cold2 = bpt_probe_resident(dir, &ctx.pos[BPT_NBLOCKS - 1]);

        struct block_prefetch_config cfg = bpt_cfg(4u * 1024u * 1024u);
        atomic_store(&ctx.cursor, 0);
        ASSERT(block_prefetch_start(dir, &cfg, bpt_cursor, &ctx, bpt_pos, &ctx));
        ASSERT(bpt_wait_processed((uint64_t)BPT_NBLOCKS, 30000));

        if (cold2 == 0) {
            int hot = bpt_probe_resident(dir, &ctx.pos[BPT_NBLOCKS - 1]);
            ASSERT(hot == 1);   /* the causal precondition for the latency win */
        }

        int64_t t1 = platform_time_monotonic_us();
        struct block wb;
        block_init(&wb);
        (void)read_block_from_disk_pread(&wb, &ctx.pos[BPT_NBLOCKS - 1], dir);
        block_free(&wb);
        int64_t warm_us = platform_time_monotonic_us() - t1;

        printf("(cold_read=%lldus warm_read=%lldus warmed=%llu "
               "nowait_misses=%llu hits=%llu) ",
               (long long)cold_us, (long long)warm_us,
               (unsigned long long)block_prefetch_warmed(),
               (unsigned long long)block_prefetch_nowait_misses(),
               (unsigned long long)block_prefetch_warm_hits());

        block_prefetch_stop();
    } TEST_END

    bpt_cleanup(dir);
    return failures;
}

/* Heights two and three refer to the selected frame by payload and header
 * position. Processing height three guarantees the height-two LRU write has
 * completed, even when the worker and assertion run on different CPUs. */
static bool bpt_profile_frames(const struct chain_research_descriptor *d, const char *dir)
{
    struct bpt_ctx ctx = { .n = 3, .gap_at = -1, .bad_file_at = -1 };
    struct byte_stream in;
    stream_init_from_data(&in, d->genesis_wire, d->genesis_wire_len);
    struct block b;
    block_init(&b);
    const uint8_t foreign[4] = {0x24, 0xe9, 0x27, 0x64};
    for (int i = 0; i < 2; i++) disk_block_pos_init(&ctx.pos[i]);
    bool ok = block_deserialize(&b, &in) &&
        write_block_to_disk(&b, &ctx.pos[0], dir, foreign) &&
        write_block_to_disk(&b, &ctx.pos[1], dir, d->chain->pchMessageStart);
    block_free(&b);
    stream_free(&in);
    if (!ok || ctx.pos[1].nPos < 8) return false;
    ctx.pos[2] = ctx.pos[1];
    ctx.pos[2].nPos -= 8;
    struct block_prefetch_config cfg = bpt_cfg(64 * 1024);
    cfg.force_warm = true;
    if (!block_prefetch_start(dir, &cfg, bpt_cursor, &ctx, bpt_pos, &ctx)) return false;
    uint8_t bytes[4096];
    ok = bpt_wait_processed(2, 30000) &&
        block_prefetch_lru_get(&ctx.pos[0], bytes, sizeof(bytes)) == -1 &&
        block_prefetch_lru_get(&ctx.pos[1], bytes, sizeof(bytes)) == (ssize_t)d->genesis_wire_len &&
        !memcmp(bytes, d->genesis_wire, d->genesis_wire_len);
    block_prefetch_stop();
    return ok;
}

static int t_profile_frames(void)
{
    char dir[256];
    bpt_make_dir(dir, sizeof(dir));
    bool selected = chain_research_profile_select(CHAIN_RESEARCH_IRONWOOD);
    bool ok = selected && bpt_profile_frames(chain_research_profile_current(), dir);
    chain_params_select(CHAIN_MAIN);
    disk_block_io_close_cache();
    bpt_cleanup(dir);
    printf("profile prefetch retains selected genesis and skips foreign frame... %s\n", ok ? "OK" : "FAIL");
    return ok ? 0 : 1;
}

/* Wait for retention, not the warmed counter (incremented before LRU store). */
static bool bpt_wait_retained(size_t count)
{
    int64_t deadline = platform_time_monotonic_us() + 30000000;
    while (block_prefetch_lru_count() != count) {
        if (platform_time_monotonic_us() >= deadline)
            return false;
        struct timespec ts = { .tv_nsec = 2000000L };
        nanosleep(&ts, NULL); /* real-clock: bounded wait for asynchronous fixture retention */
    }
    return true;
}

static void bpt_pressure_tick(int64_t used)
{
    struct os_proc_mem forced = {
        .rss_bytes = used, .vsize_bytes = used,
        .cgroup_current = -1, .cgroup_high = -1, .cgroup_max = -1,
        .sys_total_bytes = 1000, .sys_avail_bytes = 1000 - used,
    };
    os_proc_mem_set_override(&forced);
    mem_pressure_poll_tick();
}

/* Repeated fixture runs also prove registration survives registry reset. */
static int t_pressure_shrink(int count)
{
    int failures = 0;
    block_prefetch_stop();
    mem_pressure_reset_for_testing();
    char dir[256];
    bpt_make_dir(dir, sizeof(dir));
    struct bpt_ctx ctx = { .n = count, .gap_at = -1, .bad_file_at = -1 };
    uint8_t bodies[BPT_NBLOCKS][4096];
    ssize_t lengths[BPT_NBLOCKS];

    TEST_CASE("pressure: nominal/elevated retain, high halves, critical clears") {
        for (int i = 0; i < count; i++) {
            disk_block_pos_init(&ctx.pos[i]); /* allocate distinct append frames */
            ASSERT(bpt_write_block(dir, &ctx.pos[i], 5000 + i));
        }
        struct block_prefetch_config cfg = bpt_cfg(4u * 1024u * 1024u);
        cfg.force_warm = true;
        ASSERT(block_prefetch_start(dir, &cfg, bpt_cursor, &ctx, bpt_pos, &ctx));
        ASSERT(bpt_wait_retained((size_t)count));
        size_t before = block_prefetch_lru_bytes();
        for (int i = 0; i < count; i++) {
            lengths[i] = block_prefetch_lru_get(&ctx.pos[i], bodies[i], sizeof(bodies[i]));
            ASSERT(lengths[i] > 0);
        }
        bpt_pressure_tick(100);
        ASSERT(mem_pressure_current() == MEM_NOMINAL);
        ASSERT(block_prefetch_lru_count() == (size_t)count);
        ASSERT(block_prefetch_lru_bytes() == before);
        bpt_pressure_tick(600);
        ASSERT(mem_pressure_current() == MEM_ELEVATED);
        ASSERT(block_prefetch_lru_count() == (size_t)count);
        ASSERT(block_prefetch_lru_bytes() == before);
        bpt_pressure_tick(800);
        ASSERT(mem_pressure_current() == MEM_HIGH);
        ASSERT(block_prefetch_lru_count() == (size_t)(count / 2));
        ASSERT(block_prefetch_lru_bytes() <= before / 2);
        for (int i = 0; i < count; i++) {
            uint8_t body[4096];
            ssize_t len = block_prefetch_lru_get(&ctx.pos[i], body, sizeof(body));
            if (i < (count + 1) / 2) {
                ASSERT(len == -1);
            } else {
                ASSERT(len == lengths[i]);
                ASSERT(memcmp(body, bodies[i], (size_t)len) == 0);
            }
        }
        bpt_pressure_tick(950);
        ASSERT(mem_pressure_current() == MEM_CRITICAL);
        ASSERT(block_prefetch_lru_count() == 0);
        ASSERT(block_prefetch_lru_bytes() == 0);
    } TEST_END

    block_prefetch_stop();
    mem_pressure_reset_for_testing();
    os_proc_mem_set_override(NULL);
    bpt_cleanup(dir);
    return failures;
}

static void bpt_make_at(const char *dir)
{
    bpt_mkdir("./test-tmp");
    bpt_mkdir(dir);
    char blocks[512];
    snprintf(blocks, sizeof(blocks), "%s/blocks", dir);
    bpt_mkdir(blocks);
}

/* Colliding keys, FIFO eviction, and pressure shrink share one armed table. */
static int t_lru_o1_index(void)
{
    int failures = 0;
    block_prefetch_stop();
    mem_pressure_reset_for_testing();

    TEST_CASE("lru index: collisions, eviction, pressure, json counters") {
        block_prefetch_test_arm("datadir-a", 64u * 1024u);
        unsigned slots = block_prefetch_test_hash_slots();
        uint32_t target = block_prefetch_test_key_hash(0, 0) % slots;
        unsigned keys[3] = {0, 0, 0};
        int found = 0;
        for (unsigned p = 1; found < 3 && p < 2000000u; p++) {
            if ((block_prefetch_test_key_hash(7, p) % slots) == target)
                keys[found++] = p;
        }
        ASSERT(found == 3);

        uint8_t body[3][8];
        struct disk_block_pos pos[3];
        for (int i = 0; i < 3; i++) {
            memset(body[i], (uint8_t)(0x10 + i), sizeof(body[i]));
            disk_block_pos_init(&pos[i]);
            pos[i].nFile = 7;
            pos[i].nPos = keys[i];
            ASSERT(block_prefetch_test_store(&pos[i], body[i], 8));
        }
        uint8_t got[8];
        for (int i = 0; i < 3; i++) {
            ASSERT(block_prefetch_lru_get(&pos[i], got, sizeof(got)) == 8);
            ASSERT(memcmp(got, body[i], 8) == 0);
        }
        uint8_t *owned = NULL;
        size_t owned_len = 0;
        ASSERT(!block_prefetch_lru_take("other-datadir", pos[0], &owned, &owned_len));
        ASSERT(owned == NULL);
        ASSERT(block_prefetch_lru_count() == 3);
        ASSERT(block_prefetch_lru_take("datadir-a", pos[1], &owned, &owned_len));
        ASSERT(owned_len == 8 && memcmp(owned, body[1], 8) == 0);
        free(owned);
        ASSERT(block_prefetch_lru_get(&pos[1], got, sizeof(got)) == -1);
        ASSERT(block_prefetch_lru_get(&pos[0], got, sizeof(got)) == 8);
        ASSERT(block_prefetch_lru_get(&pos[2], got, sizeof(got)) == 8);

        uint8_t older_b[4] = {1, 2, 3, 4};
        uint8_t newer_b[4] = {5, 6, 7, 8};
        struct disk_block_pos dup;
        disk_block_pos_init(&dup);
        dup.nFile = 3;
        dup.nPos = 99;
        ASSERT(block_prefetch_test_store(&dup, older_b, 4));
        ASSERT(block_prefetch_test_store(&dup, newer_b, 4));
        ASSERT(block_prefetch_lru_get(&dup, got, sizeof(got)) == 4);
        ASSERT(memcmp(got, newer_b, 4) == 0);
        ASSERT(block_prefetch_lru_take("datadir-a", dup, &owned, &owned_len));
        ASSERT(owned_len == 4 && memcmp(owned, newer_b, 4) == 0);
        free(owned);
        ASSERT(block_prefetch_lru_get(&dup, got, sizeof(got)) == 4);
        ASSERT(memcmp(got, older_b, 4) == 0);

        block_prefetch_test_arm("datadir-a", 24);
        uint8_t chunk[16];
        memset(chunk, 0xab, sizeof(chunk));
        struct disk_block_pos a, b;
        disk_block_pos_init(&a);
        disk_block_pos_init(&b);
        a.nFile = 1;
        a.nPos = 10;
        b.nFile = 1;
        b.nPos = 20;
        ASSERT(block_prefetch_test_store(&a, chunk, 16));
        ASSERT(!block_prefetch_test_store(&b, chunk, 16));
        ASSERT(block_prefetch_lru_count() == 1);
        ASSERT(block_prefetch_lru_bytes() == 16);
        ASSERT(block_prefetch_lru_get(&a, chunk, sizeof(chunk)) == -1);
        ASSERT(block_prefetch_lru_get(&b, chunk, sizeof(chunk)) == 16);

        block_prefetch_test_arm("datadir-a", 4096);
        struct disk_block_pos many[4];
        uint8_t piece[32];
        memset(piece, 0xcd, sizeof(piece));
        for (int i = 0; i < 4; i++) {
            disk_block_pos_init(&many[i]);
            many[i].nFile = 4;
            many[i].nPos = (unsigned)(100 + i);
            piece[0] = (uint8_t)i;
            ASSERT(block_prefetch_test_store(&many[i], piece, 32));
        }
        ASSERT(block_prefetch_lru_count() == 4);
        bpt_pressure_tick(800);
        ASSERT(mem_pressure_current() == MEM_HIGH);
        ASSERT(block_prefetch_lru_count() == 2);
        ASSERT(block_prefetch_lru_get(&many[0], piece, sizeof(piece)) == -1);
        ASSERT(block_prefetch_lru_get(&many[1], piece, sizeof(piece)) == -1);
        ASSERT(block_prefetch_lru_get(&many[2], piece, sizeof(piece)) == 32);
        ASSERT(block_prefetch_lru_get(&many[3], piece, sizeof(piece)) == 32);
        bpt_pressure_tick(950);
        ASSERT(mem_pressure_current() == MEM_CRITICAL);
        ASSERT(block_prefetch_lru_count() == 0);
        ASSERT(block_prefetch_lru_bytes() == 0);

        struct json_value v;
        json_init(&v);
        ASSERT(block_prefetch_dump_state_json(&v, NULL));
        const struct json_value *hits = json_get(&v, "lru_hits");
        const struct json_value *misses = json_get(&v, "lru_misses");
        ASSERT(hits && json_get_int(hits) == (int64_t)block_prefetch_lru_hits());
        ASSERT(misses && json_get_int(misses) == (int64_t)block_prefetch_lru_misses());
        ASSERT(json_get_int(hits) > 0);
        ASSERT(json_get_int(misses) > 0);
        json_free(&v);
    } TEST_END

    block_prefetch_test_arm("", 0);
    mem_pressure_reset_for_testing();
    os_proc_mem_set_override(NULL);
    return failures;
}

/* Profiled read returns the cached body with the blk file renamed away, and
 * a different datadir cannot observe those bytes. */
static int t_lru_read_hit(void)
{
    int failures = 0;
    block_prefetch_stop();
    char dir_a[256], dir_b[256];
    snprintf(dir_a, sizeof(dir_a), "./test-tmp/%d_bp_hit_a", bpt_pid());
    snprintf(dir_b, sizeof(dir_b), "./test-tmp/%d_bp_hit_b", bpt_pid());
    bpt_make_at(dir_a);
    bpt_make_at(dir_b);

    TEST_CASE("profiled read: lru hit matches disk bytes and rejects other datadir") {
        struct bpt_ctx ctx = { .n = 2, .gap_at = -1, .bad_file_at = -1 };
        disk_block_pos_init(&ctx.pos[0]);
        disk_block_pos_init(&ctx.pos[1]);
        ASSERT(bpt_write_block(dir_a, &ctx.pos[0], 1111));
        ASSERT(bpt_write_block(dir_a, &ctx.pos[1], 1112));
        struct disk_block_pos bpos;
        disk_block_pos_init(&bpos);
        ASSERT(bpt_write_block(dir_b, &bpos, 2222));
        ASSERT(ctx.pos[0].nFile == bpos.nFile);
        ASSERT(ctx.pos[0].nPos == bpos.nPos);

        struct block_prefetch_config cfg = bpt_cfg(4u * 1024u * 1024u);
        cfg.force_warm = true;
        cfg.window = 4;
        atomic_store(&ctx.cursor, 0);
        ASSERT(block_prefetch_start(dir_a, &cfg, bpt_cursor, &ctx, bpt_pos, &ctx));
        ASSERT(bpt_wait_retained(2));
        ASSERT(strcmp(block_prefetch_datadir(), dir_a) == 0);

        uint64_t misses = block_prefetch_lru_misses();
        struct block foreign;
        block_init(&foreign);
        ASSERT(read_block_from_disk_pread_profiled(&foreign, &bpos, dir_b, NULL, NULL));
        ASSERT(foreign.header.nTime == 2222);
        ASSERT(block_prefetch_lru_count() == 2);
        ASSERT(block_prefetch_lru_misses() == misses + 1);
        block_free(&foreign);

        uint8_t *toss = NULL;
        size_t toss_len = 0;
        ASSERT(block_prefetch_lru_take(dir_a, ctx.pos[1], &toss, &toss_len));
        free(toss);
        uint8_t garbage[8];
        memset(garbage, 0xff, sizeof(garbage));
        ASSERT(block_prefetch_test_store(&ctx.pos[1], garbage, sizeof(garbage)));
        struct block fallback;
        block_init(&fallback);
        ASSERT(read_block_from_disk_pread_profiled(&fallback, &ctx.pos[1], dir_a,
                                                  NULL, NULL));
        ASSERT(fallback.header.nTime == 1112);
        block_free(&fallback);

        uint8_t raw[8192];
        ssize_t raw_len = block_prefetch_lru_get(&ctx.pos[0], raw, sizeof(raw));
        ASSERT(raw_len > 0);
        char path[512], aside[560];
        ASSERT(get_block_pos_filename(path, sizeof(path), dir_a, &ctx.pos[0], "blk"));
        snprintf(aside, sizeof(aside), "%s.aside", path);
        ASSERT(rename(path, aside) == 0);

        uint64_t hits = block_prefetch_lru_hits();
        struct block loaded;
        block_init(&loaded);
        ASSERT(read_block_from_disk_pread_profiled(&loaded, &ctx.pos[0], dir_a,
                                                  NULL, NULL));
        ASSERT(block_prefetch_lru_hits() == hits + 1);
        struct byte_stream in;
        stream_init_from_data(&in, raw, (size_t)raw_len);
        struct block cached;
        block_init(&cached);
        ASSERT(block_deserialize(&cached, &in));
        ASSERT(memcmp(&cached.header, &loaded.header, sizeof(cached.header)) == 0);
        ASSERT(cached.num_vtx == loaded.num_vtx);
        ASSERT(loaded.header.nTime == 1111);
        stream_free(&in);
        block_free(&cached);
        block_free(&loaded);

        struct block again;
        block_init(&again);
        ASSERT(!read_block_from_disk_pread_profiled(&again, &ctx.pos[0], dir_a,
                                                   NULL, NULL));
        block_free(&again);

        struct json_value v;
        json_init(&v);
        ASSERT(block_prefetch_dump_state_json(&v, NULL));
        ASSERT(json_get(&v, "lru_hits") != NULL);
        ASSERT(json_get(&v, "lru_misses") != NULL);
        json_free(&v);
        block_prefetch_stop();
    } TEST_END

    block_prefetch_stop();
    disk_block_io_close_cache();
    bpt_cleanup(dir_a);
    bpt_cleanup(dir_b);
    return failures;
}

int test_block_prefetch(void);
int test_block_prefetch(void)
{
    printf("\n=== block_prefetch (read-ahead worker) ===\n");
    int failures = 0;
    failures += t_disabled_noop();
    failures += t_lifecycle();
    failures += t_bounded_memory();
    failures += t_misspath_failsafe();
    failures += t_warm_microbench();
    failures += t_profile_frames();
    failures += t_pressure_shrink(11);
    failures += t_pressure_shrink(1);
    failures += t_lru_o1_index();
    failures += t_lru_read_hit();
    block_prefetch_stop();        /* leave no worker running for sibling groups */
    return failures;
}
