/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0.
 * Fresh isolated guests with fixed PUBLIC credentials and bounded execution. */
#include "test/test_core.h"
#include "test/test_timing_budget.h"
#include "base/hex.h"
#include "crypto/sha256.h"
#include "platform/clock.h"
#include "platform/positioned_file.h"
#include "platform/private_file.h"
#include "util/spawn.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#if !defined(_WIN32)
#include <errno.h>
#include <sys/wait.h>
#include <unistd.h>
#define GV_BYTES (UINT64_C(16) << 20)
#define GV_DATA_BYTE UINT64_C(544)
#define GMB_SB_DATA_BYTE UINT64_C(73760)
#define GV_MAX_PARALLEL_VMS 6u

/* Per-child wall cap in ms. Set from the load-scaled budget in the test body;
 * 120 s is the idle-host nominal (see the deadline derivation there). */
static int g_gv_child_cap_ms = 120000;

enum gv_job_kind {
    GV_JOB_WRITE = 0,
    GV_JOB_READ,
    GV_JOB_WRONG,
    GV_JOB_TAMPER
};

enum gv_job_state {
    GV_STATE_READY = 0,
    GV_STATE_RUNNING,
    GV_STATE_DONE
};

struct gv_leg_spec {
    const char *kernel_name;
    const char *vol_name;
    const char *read_name;
    const char *wrong_name;
    const char *tamper_name;
    const char *write_phase;
    const char *read_phase;
    const char *wrong_phase;
    const char *tamper_phase;
    uint64_t tamper_byte;
};

struct gv_leg {
    const struct gv_leg_spec *spec;
    char kernel[4096];
    char volume[4096];
    struct platform_private_file_identity identity;
    char before[65];
    size_t stage2_done;
};

struct gv_job {
    size_t leg_idx;
    enum gv_job_kind kind;
    enum gv_job_state state;
    const char *phase;
    char volume[4096];
    char log_path[4096];
    struct platform_private_file_identity identity;
    pid_t pid;
};

struct gv_plan {
    struct gv_leg legs[2];
    struct gv_job jobs[8];
    size_t job_count;
    size_t running;
    size_t max_jobs;
    int64_t deadline;
    const char *dir;
};

static const struct gv_leg_spec g_gv_legs[2] = {
    {
        .kernel_name = "kernel",
        .vol_name = "original",
        .read_name = "original-read",
        .wrong_name = "original-wrong",
        .tamper_name = "tampered",
        .write_phase = "write",
        .read_phase = "read",
        .wrong_phase = "wrong",
        .tamper_phase = "tamper",
        .tamper_byte = GV_DATA_BYTE,
    },
    {
        .kernel_name = "kernel-mounted",
        .vol_name = "mounted",
        .read_name = "mounted-read",
        .wrong_name = "mounted-wrong",
        .tamper_name = "mounted-tampered",
        .write_phase = "mounted-write",
        .read_phase = "mounted-read",
        .wrong_phase = "mounted-wrong",
        .tamper_phase = "mounted-tamper",
        .tamper_byte = GMB_SB_DATA_BYTE,
    },
};

static bool gv_hash(const char *path, char hex[65])
{
    struct platform_positioned_file file;
    struct platform_positioned_file_snapshot before, after;
    platform_positioned_file_init(&file);
    bool ok = platform_positioned_file_open(&file, path) &&
        platform_positioned_file_snapshot(&file, &before) && before.size == GV_BYTES;
    struct sha256_ctx sha;
    sha256_init(&sha);
    uint8_t buf[4096], digest[32];
    for (uint64_t off = 0; ok && off < GV_BYTES; off += sizeof buf) {
        ok = platform_positioned_file_read(&file, buf, sizeof buf, off) == sizeof buf;
        if (ok) sha256_write(&sha, buf, sizeof buf);
    }
    if (ok) ok = platform_positioned_file_snapshot(&file, &after) &&
        platform_positioned_file_snapshot_equal(&before, &after);
    platform_positioned_file_close(&file);
    sha256_finalize(&sha, digest);
    zcl_hex_encode(digest, sizeof digest, hex);
    return ok;
}

static bool gv_identity(const char *path, struct platform_private_file_identity *identity)
{
    struct platform_private_file file;
    platform_private_file_init(&file);
    bool ok = platform_private_file_open_locked(path, &file) &&
        platform_private_file_identity(&file, identity);
    platform_private_file_close(&file);
    return ok;
}

static bool gv_same_identity(const char *path, const struct platform_private_file_identity *expected)
{
    struct platform_private_file_identity now;
    return gv_identity(path, &now) && now.volume == expected->volume && now.file == expected->file;
}

static bool gv_distinct_identity(const struct platform_private_file_identity *a,
                                 const struct platform_private_file_identity *b)
{
    return !(a->volume == b->volume && a->file == b->file);
}

static bool gv_create(const char *path)
{
    struct platform_private_file file;
    platform_private_file_init(&file);
    bool ok = platform_private_file_create(path, &file) &&
        platform_private_file_truncate(&file, GV_BYTES) &&
        platform_private_file_authority_flush(&file);
    platform_private_file_close(&file);
    return ok;
}

/* Copy to a distinct owned inode; when flip_byte < GV_BYTES, flip encrypted
 * DATA, not GELI metadata/tag.
 * g_eli_integrity.c stores a SHA256 tag32 before data in each 512-byte sector.
 * The first decrypted 4096-byte extent maps from backing offset 0; byte 544 is
 * the first data byte in the second encrypted sector. Helper observes the
 * actual backend read/write range covering 544 before qualifying each raw leg.
 * The mounted caller uses 73760: provider 65536 maps to outer 73728, then
 * skip the 32-byte authentication tag to mutate superblock DATA only. */
static bool gv_copy_bytes(const char *source, const char *target, uint64_t flip_byte)
{
    struct platform_positioned_file in;
    struct platform_private_file owner;
    platform_positioned_file_init(&in);
    platform_private_file_init(&owner);
    bool ok = platform_positioned_file_open(&in, source) &&
        platform_private_file_create(target, &owner);
    uint8_t buf[4096];
    for (uint64_t off = 0; ok && off < GV_BYTES; off += sizeof buf) {
        ok = platform_positioned_file_read(&in, buf, sizeof buf, off) == sizeof buf;
        if (ok && flip_byte >= off && flip_byte - off < sizeof buf)
            buf[flip_byte - off] ^= 1u;
        if (ok) ok = platform_private_file_write_at(&owner, buf, sizeof buf, off);
    }
    if (ok) ok = platform_private_file_authority_flush(&owner);
    /* Borrowed out is never closed independently. */
    platform_positioned_file_close(&in);
    platform_private_file_close(&owner);
    return ok;
}

static bool gv_copy(const char *source, const char *target)
{
    return gv_copy_bytes(source, target, GV_BYTES);
}

static bool gv_tamper(const char *source, const char *target, uint64_t data_byte)
{
    return data_byte < GV_BYTES && gv_copy_bytes(source, target, data_byte);
}

static bool gv_proof(const char *phase, const char *output,
                      const struct zcl_spawn_binary_observation *observed)
{
    char proof[128];
    int n = snprintf(proof, sizeof proof, "%s phase=%s ",
        strncmp(phase, "mounted-", 8) == 0 ? "PUBLIC_MOUNTED_PROOF" : "PUBLIC_GELI_PROOF", phase);
    return !observed->timed_out && !observed->overflow && observed->eof &&
        observed->exit_observed && observed->exit_code == 0 && n > 0 &&
        (size_t)n < sizeof proof && strstr(output, proof) != NULL;
}

static bool gv_write_log(const char *log_path, const char *note,
                         const char *output, size_t output_len)
{
    FILE *f = fopen(log_path, "wb");
    if (f == NULL) return false;
    bool ok = true;
    if (note != NULL && note[0] != '\0') ok = fputs(note, f) >= 0;
    if (ok && output != NULL && output_len > 0)
        ok = fwrite(output, 1, output_len, f) == output_len;
    if (fclose(f) != 0) ok = false;
    return ok;
}

static bool gv_emit_log(const char *log_path)
{
    FILE *f = fopen(log_path, "rb");
    if (f == NULL) return false;
    uint8_t buf[4096];
    bool ok = true;
    for (;;) {
        size_t n = fread(buf, 1, sizeof buf, f);
        if (n > 0 && fwrite(buf, 1, n, stdout) != n) { ok = false; break; }
        if (n < sizeof buf) {
            if (ferror(f)) ok = false;
            break;
        }
    }
    fclose(f);
    return ok && fflush(stdout) == 0;
}

static bool gv_child_to_file(const char *phase, const char *kernel, const char *volume,
                             int64_t deadline, const char *log_path)
{
    char note[256] = {0};
    int64_t remaining = deadline - clock_now_monotonic_ns();
    if (remaining <= 0) {
        snprintf(note, sizeof note,
                 "UNOBSERVED: PUBLIC GELI phase=%s shared execution budget exhausted\n", phase);
        (void)gv_write_log(log_path, note, NULL, 0);
        return false;
    }
    int timeout = remaining / 1000000 > g_gv_child_cap_ms ? g_gv_child_cap_ms
                                                          : (int)(remaining / 1000000);
    if (timeout <= 0) {
        snprintf(note, sizeof note,
                 "UNOBSERVED: PUBLIC GELI phase=%s execution budget below one millisecond\n", phase);
        (void)gv_write_log(log_path, note, NULL, 0);
        return false;
    }
    char *output = calloc(1, 131073);
    if (output == NULL) return false;
    const char *argv[] = {"build/bin/z23-machine-geli-volume", phase, kernel, volume, NULL};
    struct zcl_spawn_binary_observation observed = {0};
    struct zcl_result result = zcl_spawn_capture_binary_merged(argv, output, 131072,
                                                              timeout, &observed);
    if (observed.timed_out)
        snprintf(note, sizeof note,
                 "UNOBSERVED: PUBLIC GELI phase=%s child execution cap=%d ms exhausted\n",
                 phase, timeout);
    output[observed.output_len] = '\0';
    bool emitted = gv_write_log(log_path, note, output, observed.output_len);
    bool ok = emitted && result.ok && gv_proof(phase, output, &observed);
    free(output);
    return ok;
}

static bool gmb_unchanged(const char *volume,
                          const struct platform_private_file_identity *identity,
                          const char *before)
{
    char after[65];
    return gv_same_identity(volume, identity) && gv_hash(volume, after) &&
        strcmp(before, after) == 0;
}

/* Each z23-machine-geli-volume guest allocates RVMACHINE_RAM_DEFAULT (1 GiB)
 * and cleanses it on destroy, so bound concurrent VMs by both CPU count and
 * half of physical RAM (capped at GV_MAX_PARALLEL_VMS = 6). */
static size_t gv_max_jobs(void)
{
    size_t jobs = GV_MAX_PARALLEL_VMS;
    long cpus = sysconf(_SC_NPROCESSORS_ONLN);
    if (cpus > 0 && (size_t)cpus < jobs) jobs = (size_t)cpus;
#if defined(_SC_PHYS_PAGES) && defined(_SC_PAGESIZE)
    long pages = sysconf(_SC_PHYS_PAGES);
    long page_sz = sysconf(_SC_PAGESIZE);
    if (pages > 0 && page_sz > 0 && (uint64_t)pages <= UINT64_MAX / (uint64_t)page_sz) {
        uint64_t phys_gib = ((uint64_t)pages * (uint64_t)page_sz) >> 30;
        size_t ram_cap = phys_gib >= 2 ? (size_t)(phys_gib / 2) : 1;
        if (ram_cap < jobs) jobs = ram_cap;
    }
#endif
    return jobs > 0 ? jobs : 1;
}

static bool gv_path(char *dst, size_t cap, const char *dir, const char *name)
{
    int n = snprintf(dst, cap, "%s/%s", dir, name);
    return n > 0 && (size_t)n < cap;
}

static bool gv_add_job(struct gv_plan *p, size_t leg_idx, enum gv_job_kind kind,
                       const char *phase, const char *volume,
                       const struct platform_private_file_identity *identity)
{
    if (p->job_count >= 8) return false;
    struct gv_job *job = &p->jobs[p->job_count];
    int n_vol = snprintf(job->volume, sizeof job->volume, "%s", volume);
    int n_log = snprintf(job->log_path, sizeof job->log_path, "%s/%s.log", p->dir, phase);
    if (n_vol <= 0 || (size_t)n_vol >= sizeof job->volume ||
        n_log <= 0 || (size_t)n_log >= sizeof job->log_path) return false;
    job->leg_idx = leg_idx;
    job->kind = kind;
    job->state = GV_STATE_READY;
    job->phase = phase;
    job->identity = *identity;
    job->pid = -1;
    p->job_count++;
    return true;
}

static bool gv_prepare_leg(struct gv_plan *p, size_t leg_idx,
                           const struct gv_leg_spec *spec, const char *packet)
{
    struct gv_leg *leg = &p->legs[leg_idx];
    leg->spec = spec;
    return gv_path(leg->kernel, sizeof leg->kernel, packet, spec->kernel_name) &&
        gv_path(leg->volume, sizeof leg->volume, p->dir, spec->vol_name) &&
        gv_create(leg->volume) &&
        gv_identity(leg->volume, &leg->identity) &&
        gv_add_job(p, leg_idx, GV_JOB_WRITE, spec->write_phase,
                   leg->volume, &leg->identity);
}

static bool gv_prepare_stage2_copy(struct gv_plan *p, size_t leg_idx,
                                   enum gv_job_kind kind, const char *phase,
                                   const char *name, bool tamper)
{
    struct gv_leg *leg = &p->legs[leg_idx];
    char path[4096], hash[65];
    struct platform_private_file_identity copy_id;
    if (!gv_path(path, sizeof path, p->dir, name)) return false;
    bool copied = tamper ? gv_tamper(leg->volume, path, leg->spec->tamper_byte)
                         : gv_copy(leg->volume, path);
    if (!copied || !gv_identity(path, &copy_id) ||
        !gv_distinct_identity(&copy_id, &leg->identity) ||
        !gv_hash(path, hash)) return false;
    bool hash_ok = tamper ? strcmp(leg->before, hash) != 0
                          : strcmp(leg->before, hash) == 0;
    return hash_ok && gv_add_job(p, leg_idx, kind, phase, path, &copy_id);
}

static bool gv_finish_write(struct gv_plan *p, size_t leg_idx)
{
    struct gv_leg *leg = &p->legs[leg_idx];
    const struct gv_leg_spec *s = leg->spec;
    return gv_same_identity(leg->volume, &leg->identity) &&
        gv_hash(leg->volume, leg->before) &&
        gv_prepare_stage2_copy(p, leg_idx, GV_JOB_READ, s->read_phase, s->read_name, false) &&
        gv_prepare_stage2_copy(p, leg_idx, GV_JOB_WRONG, s->wrong_phase, s->wrong_name, false) &&
        gv_prepare_stage2_copy(p, leg_idx, GV_JOB_TAMPER, s->tamper_phase, s->tamper_name, true);
}

static bool gv_finish_stage2(struct gv_plan *p, const struct gv_job *job)
{
    struct gv_leg *leg = &p->legs[job->leg_idx];
    bool copy_ok = job->kind == GV_JOB_TAMPER
        ? gv_same_identity(job->volume, &job->identity)
        : gmb_unchanged(job->volume, &job->identity, leg->before);
    if (!copy_ok) return false;
    leg->stage2_done++;
    if (leg->stage2_done == 3)
        return gmb_unchanged(leg->volume, &leg->identity, leg->before);
    return true;
}

static bool gv_launch_ready(struct gv_plan *p)
{
    for (size_t i = 0; i < p->job_count && p->running < p->max_jobs; i++) {
        struct gv_job *job = &p->jobs[i];
        if (job->state != GV_STATE_READY) continue;
        fflush(NULL);
        pid_t pid = fork();
        if (pid < 0) return false;
        if (pid == 0) {
            bool ok = gv_child_to_file(job->phase, p->legs[job->leg_idx].kernel,
                                       job->volume, p->deadline, job->log_path);
            _exit(ok ? 0 : 1);
        }
        job->pid = pid;
        job->state = GV_STATE_RUNNING;
        p->running++;
    }
    return true;
}

static struct gv_job *gv_find_running(struct gv_plan *p, pid_t pid)
{
    for (size_t i = 0; i < p->job_count; i++) {
        if (p->jobs[i].state == GV_STATE_RUNNING && p->jobs[i].pid == pid)
            return &p->jobs[i];
    }
    return NULL;
}

static bool gv_reap_one(struct gv_plan *p, bool *ok)
{
    int status = 0;
    pid_t pid;
    do { pid = waitpid(-1, &status, 0); } while (pid < 0 && errno == EINTR);
    if (pid < 0) { *ok = false; return false; }
    struct gv_job *job = gv_find_running(p, pid);
    if (job == NULL) { *ok = false; return false; }
    job->state = GV_STATE_DONE;
    p->running--;
    bool emitted = gv_emit_log(job->log_path);
    bool child_ok = emitted && WIFEXITED(status) && WEXITSTATUS(status) == 0;
    if (!child_ok) { *ok = false; return true; }
    if (!*ok) return true;
    bool post_ok = job->kind == GV_JOB_WRITE ? gv_finish_write(p, job->leg_idx)
                                             : gv_finish_stage2(p, job);
    if (!post_ok) *ok = false;
    return true;
}

static bool gv_run_plan(struct gv_plan *p)
{
    bool ok = true;
    for (;;) {
        if (ok && !gv_launch_ready(p)) ok = false;
        if (p->running == 0) break;
        if (!gv_reap_one(p, &ok)) break;
    }
    return ok && p->job_count == 8 &&
        p->legs[0].stage2_done == 3 && p->legs[1].stage2_done == 3;
}
#endif

int test_rvmachine_geli_volume(void);
int test_rvmachine_geli_volume(void)
{
#if defined(_WIN32)
    printf("UNOBSERVED: retained GELI guest fixture has no Windows qualification\n");
    return 1;
#else
    int failures = 0;
    const char *packet = getenv("ZCL_TEST_GELI_FIXTURE_PACKET");
    if (packet == NULL || *packet == '\0') {
        printf("UNOBSERVED (ZCL_TEST_GELI_FIXTURE_PACKET exact public packet required)\n");
        return 0;
    }
    /* Clock availability and overflow are execution prerequisites, not a
     * storage-performance assertion. Capture enforces the shared budget;
     * the verdict below requires the observed guest and volume outcomes. */
    /* The guests are fixed-instruction emulations (work= counts in the proof
     * lines are deterministic), so their wall time is pure host speed: one
     * passing run took 114 s with the host at load average ~110 on 32 CPUs,
     * nearly half the 240 s idle-host budget, and a run twice as slow exhausts
     * it before the mounted phases (the failure of stacks 334, 353, 357). The nominal 240 s
     * shared and 120 s per-child budgets are therefore scaled by the measured
     * host calibration (floor 1x, cap 8x: beyond that the host is wedged).
     * Every outcome assertion below is unchanged. */
    struct test_budget total = test_budget_scale(UINT64_C(240) * 1000000u);
    struct test_budget child = test_budget_scale(UINT64_C(120) * 1000000u);
    g_gv_child_cap_ms = (int)(child.effective_us / 1000u);
    int64_t budget_ns = (int64_t)total.effective_us * 1000;
    size_t max_jobs = gv_max_jobs();
    printf("geli budget nominal_s=240 effective_s=%llu factor=%.2f max_jobs=%zu\n",
           (unsigned long long)(total.effective_us / 1000000u), total.factor, max_jobs);
    int64_t now = clock_now_monotonic_ns();
    if (now <= 0 || now > INT64_MAX - budget_ns) {
        printf("UNOBSERVED: PUBLIC GELI execution clock unavailable or deadline overflow\n");
        return 1;
    }
    int64_t deadline = now + budget_ns;
    char dir[4096];
    bool created = false;
    struct gv_plan *plan = calloc(1, sizeof *plan);
    TEST("rvmachine GELI: authenticated PUBLIC volume survives restart and refuses wrong key/data corruption") {
        ASSERT(plan != NULL);
        ASSERT(test_mkdtemp(dir, sizeof dir, "geli_public") != NULL);
        created = true;
        plan->dir = dir;
        plan->deadline = deadline;
        plan->max_jobs = max_jobs;
        ASSERT(gv_prepare_leg(plan, 0, &g_gv_legs[0], packet));
        ASSERT(gv_prepare_leg(plan, 1, &g_gv_legs[1], packet));
        ASSERT(gv_run_plan(plan));
        PASS();
    } _test_next:;
    free(plan);
    if (created && failures == 0) test_cleanup_tmpdir(dir);
    else if (created) printf("PUBLIC fixture evidence retained: %s\n", dir);
    return failures;
#endif
}
