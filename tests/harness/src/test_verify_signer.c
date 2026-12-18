/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0.
 * The fixed-result signer and publisher: a no-root dress rehearsal from the
 * real worker's qualify output to a receiver HIT byte-equal to its own cold
 * compile, and every custody, binding, conflict and identity refusal by its
 * stable token. Same-UID fixtures pass only through allow_same_uid; the
 * same calls without it, and the production entries, refuse. */
#include "test/test_core.h"

#if !defined(__linux__)
int test_verify_signer(void) { return 0; }
#else
#include "test/verify_contract_fixture.h"
#include "test/verify_signer_fixture.h"

#include "base/hex.h"
#include "sha3/sha3.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#define VSIG_SEALED "sealed"
#define VSIG_PUBLISHED "published"

int zcl_test_fixed_result_worker_main(int argc, char **argv);

static void vsig_worker_child(struct vsg_world *w, char *outdir,
                              int output, bool limit_file_size)
{
    if (dup2(output, STDOUT_FILENO) < 0) _exit(125);
    close(output);
    int null = open("/dev/null", O_WRONLY | O_CLOEXEC);
    if (null < 0 || dup2(null, STDERR_FILENO) < 0) _exit(125);
    close(null);
    if (chdir(w->cwd) != 0) _exit(125);
    const struct rlimit limit = {0, 0};
    if (limit_file_size && setrlimit(RLIMIT_FSIZE, &limit) != 0) _exit(125);
    char *args[] = {"fixed_result_worker", "qualify", w->cwd, w->target,
                    outdir, NULL};
    _exit(zcl_test_fixed_result_worker_main(5, args));
}

static bool vsig_worker_refusal(struct vsg_world *w, char *outdir,
                                bool limit_file_size, uint8_t frame[2048],
                                size_t *len)
{
    int fds[2];
    *len = 0;
    if (pipe(fds) != 0) return false;
    fflush(NULL);
    pid_t child = fork();
    if (child == 0) {
        close(fds[0]);
        vsig_worker_child(w, outdir, fds[1], limit_file_size);
    }
    close(fds[1]);
    ssize_t n = -1;
    while (child > 0 && *len < 2048u) {
        n = read(fds[0], frame + *len, 2048u - *len);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) break;
        *len += (size_t)n;
    }
    close(fds[0]);
    if (child < 0) return false;
    int status;
    pid_t done;
    do { done = waitpid(child, &status, 0); } while (done < 0 && errno == EINTR);
    return n == 0 && done == child && WIFEXITED(status) &&
           WEXITSTATUS(status) == 2;
}

static int vsig_test_worker_failure(struct vsg_world *w)
{
    static const char domain[] = "z23verify.fixed_result.worker_result.v2";
    static const struct zcl_fr_spec spec[] = {
        {"profile", ZCL_FR_KIND_TEXT, sizeof(ZCL_FR_PROFILE) - 1u},
        {"target", ZCL_FR_KIND_TEXT, ZCL_FR_TARGET_LEN},
        {"reason", ZCL_FR_KIND_TEXT, ZCL_FR_LABEL_MAX},
        {"compiler_exit", ZCL_FR_KIND_U64, 0},
        {"compiler_signal", ZCL_FR_KIND_U64, 0},
    };
    int failures = 0;
    char outdir[PATH_MAX];
    uint8_t frame[2048];
    size_t len;
    struct zcl_fr_value fields[sizeof(spec) / sizeof(spec[0])];
    TEST("verify signer: compile failure emits one canonical worker result") {
        ASSERT(vsg_path(outdir, w->build, "worker-failure"));
        ASSERT(mkdir(outdir, 0700) == 0);
        ASSERT(vsig_worker_refusal(w, outdir, true, frame, &len));
        ASSERT(len > 0);
        ASSERT(zcl_fr_decode(frame, len, domain, spec,
                             sizeof(fields) / sizeof(fields[0]), fields) == NULL);
        ASSERT(fields[0].len == sizeof(ZCL_FR_PROFILE) - 1u &&
               memcmp(fields[0].bytes, ZCL_FR_PROFILE, fields[0].len) == 0);
        ASSERT(fields[1].len == ZCL_FR_TARGET_LEN &&
               memcmp(fields[1].bytes, w->target, fields[1].len) == 0);
        ASSERT((fields[3].u64 > 0 && fields[4].u64 == 0) ||
               (fields[3].u64 == 0 && fields[4].u64 > 0));
        const char *reason = fields[4].u64 ? "compiler_signalled" : "preprocess_failed";
        ASSERT(fields[2].len == strlen(reason) &&
               memcmp(fields[2].bytes, reason, fields[2].len) == 0);
        ASSERT_STR_EQ(zcl_fr_decode(frame, len - 1u, domain, spec,
                                     sizeof(fields) / sizeof(fields[0]), fields),
                      ZCL_FR_WHY_TRUNCATED);
        ASSERT(len < sizeof(frame));
        frame[len] = 0;
        ASSERT_STR_EQ(zcl_fr_decode(frame, len + 1u, domain, spec,
                                     sizeof(fields) / sizeof(fields[0]), fields),
                      ZCL_FR_WHY_TRAILING);
        ASSERT(rmdir(outdir) == 0);
        PASS();
    } _test_next:;
    return failures;
}

static int vsig_test_worker_output_paths(struct vsg_world *w)
{
    int failures = 0;
    char outdir[PATH_MAX], link[PATH_MAX], object[PATH_MAX], nested[PATH_MAX];
    char oversized[PATH_MAX + 1u];
    uint8_t frame[2048];
    size_t len;
    TEST("verify signer: worker refuses unsafe output paths without clobber") {
        ASSERT(vsg_path(outdir, w->build, "worker-paths"));
        ASSERT(vsg_path(link, w->build, "worker-link"));
        ASSERT(vsg_path(object, outdir, "result.o"));
        ASSERT(mkdir(outdir, 0700) == 0 && symlink(outdir, link) == 0);
        ASSERT(vsig_worker_refusal(w, link, false, frame, &len) && len == 0);
        ASSERT(vsg_path(nested, outdir, "nested") && mkdir(nested, 0700) == 0);
        ASSERT(vsg_path(nested, link, "nested"));
        ASSERT(vsig_worker_refusal(w, nested, false, frame, &len) && len == 0);
        ASSERT(unlink(link) == 0);
        ASSERT(vsg_path(nested, outdir, "nested") && rmdir(nested) == 0);
        ASSERT(vsig_worker_refusal(w, "", false, frame, &len) && len == 0);
        memset(oversized, 'x', sizeof(oversized) - 1u);
        oversized[0] = '/';
        oversized[sizeof(oversized) - 1u] = '\0';
        ASSERT(vsig_worker_refusal(w, oversized, false, frame, &len) && len == 0);
        ASSERT(symlink("uncreated", object) == 0);
        ASSERT(vsig_worker_refusal(w, outdir, false, frame, &len) && len == 0);
        ASSERT(readlink(object, oversized, sizeof(oversized)) == 9);
        ASSERT(unlink(object) == 0);
        int fd = open(object, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
        ASSERT(fd >= 0);
        int sized = ftruncate(fd, 8 * 1024 * 1024 + 1);
        int closed = close(fd);
        ASSERT(sized == 0 && closed == 0);
        ASSERT(vsig_worker_refusal(w, outdir, false, frame, &len) && len == 0);
        struct stat st;
        ASSERT(stat(object, &st) == 0 && st.st_size == 8 * 1024 * 1024 + 1);
        ASSERT(unlink(object) == 0 && rmdir(outdir) == 0);
        PASS();
    } _test_next:;
    return failures;
}

/* ── helpers ──────────────────────────────────────────────────────────── */

static struct vsg_state *vsig_state(struct vsg_world *w)
{
    struct vsg_state *s = calloc(1u, sizeof(*s));
    if (s && !vsg_state_make(w, s)) {
        free(s);
        s = NULL;
    }
    return s;
}

static const char *vsig_seal_with(const struct zcl_frs_fixture *fx,
                                  const char *launch,
                                  struct zcl_frs_result *out)
{
    vsg_seal(fx, launch, out);
    return out->reason ? out->reason : VSIG_SEALED;
}

static const char *vsig_seal(const struct vsg_state *s, bool pass,
                             struct zcl_frs_result *out)
{
    struct zcl_frs_fixture fx = vsg_signer(s);
    return vsig_seal_with(&fx, pass ? s->pass_launch : s->fail_launch, out);
}

static const char *vsig_publish_with(const struct zcl_frp_fixture *fx,
                                     const char *record,
                                     struct zcl_frp_result *out)
{
    zcl_frp_publish_fixture(fx, record, out);
    return out->reason ? out->reason : VSIG_PUBLISHED;
}

static const char *vsig_publish(const struct vsg_state *s, const char *record,
                                struct zcl_frp_result *out)
{
    struct zcl_frp_fixture fx = vsg_publisher(s);
    return vsig_publish_with(&fx, record, out);
}

/* Seal the PASS launch, for cases that tamper with staging afterwards. */
static bool vsig_sealed(const struct vsg_state *s,
                        struct zcl_frs_result *out)
{
    return strcmp(vsig_seal(s, true, out), VSIG_SEALED) == 0;
}

/* "hit:", "block:" or "cold:" and the lookup's reason, for one assert. */
static const char *vsig_verdict(const struct zcl_verify_store_result *r,
                                char out[128])
{
    static const char *const names[] = {"cold", "hit", "block"};
    unsigned v = (unsigned)r->verdict;
    (void)snprintf(out, 128u, "%s:%s", v < 3u ? names[v] : "unknown",
                   r->reason ? r->reason : "");
    return out;
}

static const char *vsig_lookup(struct vsg_world *w, const struct vsg_state *s,
                               const char *tag, char out[128])
{
    struct zcl_verify_store_result r = {0};
    struct vsg_bytes cold = {0};
    const char *v = vsg_receive(w, s, tag, true, &r, &cold)
                        ? vsig_verdict(&r, out) : "receiver_failed";
    zcl_verify_store_result_release(&r);
    vsg_bytes_free(&cold);
    return v;
}

static bool vsig_has_prefix(const char *s, const char *prefix)
{
    return strncmp(s, prefix, strlen(prefix)) == 0;
}

static bool vsig_staged(const struct vsg_state *s, const char *record,
                        const char *name, char out[PATH_MAX])
{
    char dir[PATH_MAX];
    return vsg_path(dir, s->staging, record) && vsg_path(out, dir, name);
}

static bool vsig_stored(const struct vsg_state *s,
                        const struct zcl_frp_result *p, const char *name,
                        char out[PATH_MAX])
{
    char store[PATH_MAX], key[PATH_MAX], rec[PATH_MAX];
    return vsg_path(store, s->dir, "store") &&
           vsg_path(key, store, p->store_key) &&
           vsg_path(rec, key, p->record_sha3) && vsg_path(out, rec, name);
}

static bool vsig_file_hash(const char *path, uint8_t out[32])
{
    FILE *f = fopen(path, "rb");
    if (!f) return false;
    uint8_t buf[65536];
    size_t n = fread(buf, 1, sizeof(buf), f);
    bool ok = ferror(f) == 0 && feof(f) != 0;
    (void)fclose(f);
    zcl_sha3_256(buf, n, out);
    return ok;
}

static bool vsig_dir_nonempty(const char *parent, const char *name)
{
    char path[PATH_MAX];
    struct stat st;
    return vsg_path(path, parent, name) && stat(path, &st) == 0 &&
           st.st_nlink >= 2u && rmdir(path) != 0 && errno == ENOTEMPTY;
}

/* A launch receipt for the same compile under a new request nonce. */
static bool vsig_renonce(const struct vsg_world *w, uint8_t *out, size_t *len)
{
    struct zcl_fr_receipt r;
    if (!zcl_fr_receipt_parse(w->pass.bytes, w->pass.len, &r, NULL))
        return false;
    memcpy(r.request_nonce, "ffeeddccbbaa99887766554433221100", ZCL_FR_ID_LEN);
    return zcl_fr_receipt_encode(&r, out, VSG_RECEIPT_CAP, len, NULL);
}

/* ── the dress rehearsal ──────────────────────────────────────────────── */

static void vsig_evidence(const struct vsg_world *w,
                          const struct zcl_frp_result *p,
                          const struct vsg_bytes *cold)
{
    char object[65], receipt[65];
    vsg_hex(cold->p, cold->n, object);
    vsg_hex(w->pass.bytes, w->pass.len, receipt);
    printf("verify signer evidence: object_bytes=%zu object_sha3=%s "
           "receipt_sha3=%s store_key=%s record_sha3=%s verdict=hit "
           "cold_equal=1\n", cold->n, object, receipt, p->store_key,
           p->record_sha3);
}

static int vsig_test_rehearsal(struct vsg_world *w)
{
    int failures = 0;
    struct vsg_state *s = vsig_state(w);
    struct zcl_verify_store_result r = {0};
    struct vsg_bytes cold = {0};
    struct zcl_frp_result p = {0};
    char verdict[128];
    TEST("verify signer: worker, launcher, signer, publisher, receiver HIT") {
        struct zcl_frs_result sealed;
        ASSERT(s);
        ASSERT_STR_EQ(vsig_seal(s, true, &sealed), VSIG_SEALED);
        ASSERT(!sealed.failure && sealed.exit_code == 0);
        ASSERT_STR_EQ(vsig_publish(s, sealed.record_sha3, &p),
                      VSIG_PUBLISHED);
        ASSERT(!p.failure && !p.conflict_recorded);
        ASSERT_STR_EQ(p.store_key, sealed.store_key);
        ASSERT_STR_EQ(p.record_sha3, sealed.record_sha3);
        ASSERT(vsg_receive(w, s, "rehearsal", true, &r, &cold));
        ASSERT(vsig_has_prefix(vsig_verdict(&r, verdict), "hit:"));
        ASSERT_STR_EQ(r.store_key, p.store_key);
        ASSERT(r.object_len == cold.n && cold.n > 0 &&
               memcmp(r.object, cold.p, cold.n) == 0);
        ASSERT(w->object.n == cold.n &&
               memcmp(w->object.p, cold.p, cold.n) == 0);
        ASSERT(r.depfile_len == w->deps.n &&
               memcmp(r.depfile, w->deps.p, w->deps.n) == 0);
        PASS();
        vsig_evidence(w, &p, &cold);
    } _test_next:;
    zcl_verify_store_result_release(&r);
    vsg_bytes_free(&cold);
    free(s);
    return failures;
}

/* A published record in the developer's own site, looked up as a
 * production receiver would: without allow_same_uid it never HITs. */
static int vsig_test_developer_uid(struct vsg_world *w)
{
    int failures = 0;
    struct vsg_state *s = vsig_state(w);
    struct zcl_verify_store_result r = {0};
    struct vsg_bytes cold = {0};
    char verdict[128];
    TEST("verify signer: the developer UID's record is refused without the "
         "fixture flag") {
        struct zcl_frs_result sealed;
        struct zcl_frp_result p;
        ASSERT(s && vsig_sealed(s, &sealed));
        ASSERT_STR_EQ(vsig_publish(s, sealed.record_sha3, &p),
                      VSIG_PUBLISHED);
        ASSERT(vsg_receive(w, s, "developer", false, &r, &cold));
        ASSERT_STR_EQ(vsig_verdict(&r, verdict), "cold:store_owner_same_uid");
        PASS();
    } _test_next:;
    zcl_verify_store_result_release(&r);
    vsg_bytes_free(&cold);
    free(s);
    return failures;
}

/* ── signer: launch custody ───────────────────────────────────────────── */

static int vsig_test_receipt_custody(struct vsg_world *w)
{
    int failures = 0;
    struct vsg_state *s = vsig_state(w);
    TEST("verify signer: a receipt the launcher UID did not write refuses") {
        struct zcl_frs_result out;
        ASSERT(s);
        struct zcl_frs_fixture fx = vsg_signer(s);
        fx.trust.launcher_uid += 1u;
        ASSERT_STR_EQ(vsig_seal_with(&fx, s->pass_launch, &out),
                      ZCL_FRS_WHY_RECEIPT_OWNER);
        ASSERT(vsg_file_replace(s->pass_launch, "launch.bin", w->pass.bytes,
                                w->pass.len, 0644u));
        ASSERT_STR_EQ(vsig_seal(s, true, &out), ZCL_FRS_WHY_RECEIPT_UNSAFE);
        ASSERT(vsg_file_replace(s->pass_launch, "launch.bin", w->pass.bytes,
                                w->pass.len, 0444u));
        ASSERT(vsg_file_replace(s->fail_launch, "object.o", w->object.p,
                                w->object.n, 0400u));
        ASSERT_STR_EQ(vsig_seal(s, false, &out), ZCL_FRS_WHY_INPUTS);
        char path[PATH_MAX];
        ASSERT(vsg_path(path, s->pass_launch, "launch.bin") &&
               unlink(path) == 0);
        ASSERT_STR_EQ(vsig_seal(s, true, &out), ZCL_FRS_WHY_RECEIPT_UNSAFE);
        PASS();
    } _test_next:;
    free(s);
    return failures;
}

static int vsig_test_artifact_swap(struct vsg_world *w)
{
    int failures = 0;
    static const char *const names[] = {
        "object.o", "deps.d", "stderr.bin", "preprocessed.i"};
    TEST("verify signer: an artifact swapped after the receipt refuses") {
        for (size_t i = 0; i < sizeof(names) / sizeof(names[0]); i++) {
            struct vsg_state *s = vsig_state(w);
            struct zcl_frs_result out;
            bool swapped = s && vsg_file_replace(s->pass_launch, names[i],
                                                 "swapped\n", 8u, 0400u);
            const char *why = swapped ? vsig_seal(s, true, &out) : "setup";
            free(s);
            ASSERT_STR_EQ(why, ZCL_FR_WHY_RECEIPT_ARTIFACT);
        }
        PASS();
    } _test_next:;
    return failures;
}

static int vsig_test_trust_drift(struct vsg_world *w)
{
    int failures = 0;
    struct vsg_state *s = vsig_state(w);
    struct zcl_fixed_result_v2_roots drift = w->pins;
    drift.worker[0] ^= 0x01u;
    TEST("verify signer: installed pins or profile drift refuses") {
        struct zcl_frs_result out;
        ASSERT(s);
        ASSERT(vsg_etc_pins(s, &drift));
        ASSERT_STR_EQ(vsig_seal(s, true, &out), ZCL_FR_WHY_PIN_MISMATCH);
        ASSERT(vsg_etc_pins(s, &w->pins));
        ASSERT(vsg_etc_write(s, ZCL_FRT_PROFILE, "-O2\n", 4u));
        ASSERT_STR_EQ(vsig_seal(s, true, &out), ZCL_FRT_WHY_PROFILE_MISMATCH);
        ASSERT(vsg_etc_write(s, ZCL_FRT_PROFILE, w->profile.p, w->profile.n));
        ASSERT(vsg_file_replace(s->etc, ZCL_FRT_PINS, "x", 1u, 0644u));
        ASSERT(!vsig_has_prefix(vsig_seal(s, true, &out), VSIG_SEALED));
        ASSERT(vsg_etc_pins(s, &w->pins));
        ASSERT_STR_EQ(vsig_seal(s, true, &out), VSIG_SEALED);
        PASS();
    } _test_next:;
    free(s);
    return failures;
}

/* ── trust and launcher: custody, tamper and clean refusal ─────────────── */

#define VSIG_LOADED "loaded"

/* Prototypes of the wrappers verify_signer_fixture.c defines next to its
 * copy of the real launcher. */
int vsg_launcher_open(int anchor, const char *rel, bool directory);
bool vsg_launcher_pin(int fd, const uint8_t expected[32]);
bool vsg_launcher_read(int fd, uint8_t *out, size_t cap, size_t *length);
bool vsg_launcher_tree_line(const char *output, size_t used,
                            const uint8_t tree[32]);
const char *vsg_launcher_fixed_roots(
    const struct zcl_fixed_result_v2_roots *pins);
static uint8_t *vsig_find(uint8_t *hay, size_t n, const uint8_t *needle,
                          size_t m);

/* Every byte of `p` is zero. */
static bool vsig_all_zero(const void *p, size_t n)
{
    const uint8_t *b = p;
    uint8_t bits = 0;
    for (size_t i = 0; i < n; i++) bits |= b[i];
    return bits == 0;
}

/* Descriptors this process has open. */
static int vsig_open_fds(void)
{
    DIR *d = opendir("/proc/self/fd");
    int n = d ? 0 : -1;
    const struct dirent *e;
    while (d && (e = readdir(d)) != NULL)
        if (e->d_name[0] != '.') n++;
    if (d) (void)closedir(d);
    return n;
}

/* Close `*fd` once and leave it -1, wherever a test leaves off. */
static void vsig_close(int *fd)
{
    if (*fd >= 0) (void)close(*fd);
    *fd = -1;
}

/* True when a call meant to be refused returned no descriptor. One it
 * should never have returned is closed before the caller's assertion
 * fails. */
static bool vsig_refused_fd(int fd)
{
    bool refused = fd < 0;
    vsig_close(&fd);
    return refused;
}

/* The trust reader's directory calls below `root`: the plain path opens,
 * and a parent-relative, ".", empty or absolute path, or a directory name
 * that is not one plain component, refuses by its token. NULL, or the
 * step that failed; an unexpected descriptor is closed. */
static const char *vsig_dirs_confined(int root, uint32_t me)
{
    static const char *const off_path[] = {"etc/../etc", "etc/./z23verify",
                                           "/etc", ""};
    static const char *const off_why[] = {
        ZCL_FRT_WHY_PATH_UNSAFE, ZCL_FRT_WHY_PATH_UNSAFE,
        ZCL_FRT_WHY_ARGUMENTS, ZCL_FRT_WHY_ARGUMENTS};
    static const char *const not_names[] = {"",  ".",    "..",
                                            "etc/z23verify", "/etc"};
    const char *why = NULL;
    int good = zcl_frt_open_path(root, "etc/z23verify", me, &why);
    bool ok = good >= 0 && why == NULL;
    vsig_close(&good);
    if (!ok) return "open_path";
    for (size_t i = 0; i < sizeof(off_path) / sizeof(off_path[0]); i++) {
        why = NULL;
        if (!vsig_refused_fd(zcl_frt_open_path(root, off_path[i], me, &why)))
            return "off_path";
        if (!why || strcmp(why, off_why[i]) != 0) return "off_path_token";
    }
    for (size_t i = 0; i < sizeof(not_names) / sizeof(not_names[0]); i++) {
        why = NULL;
        if (!vsig_refused_fd(zcl_frt_open_dir(root, not_names[i], me, false,
                                              &why)))
            return "open_dir_name";
        if (!why || strcmp(why, ZCL_FRT_WHY_ARGUMENTS) != 0)
            return "open_dir_name_token";
    }
    why = NULL;
    int site = zcl_frt_open_dir(root, "etc", me, false, &why);
    ok = site >= 0 && why == NULL;
    vsig_close(&site);
    return ok ? NULL : "open_dir";
}

/* A step's result for one assertion: "" when it passed. */
static const char *vsig_step(const char *step)
{
    return step ? step : "";
}

/* The site's trust as the signer's fixture loads it: VSIG_LOADED or the
 * refusal token. `out` starts as garbage, so a refusal that leaves anything
 * behind is visible. */
static const char *vsig_trust_load(const struct vsg_state *s,
                                   struct zcl_frt_trust *out)
{
    struct zcl_frt_fixture fx = vsg_signer(s).trust;
    const char *why = NULL;
    memset(out, 0xa5, sizeof(*out));
    if (zcl_frt_load_fixture(&fx, out, &why)) return VSIG_LOADED;
    return why ? why : "no_token";
}

static int vsig_test_trust_custody(struct vsg_world *w)
{
    int failures = 0;
    struct vsg_state *s = vsig_state(w);
    char path[PATH_MAX], extra[PATH_MAX];
    struct zcl_frt_trust t;
    int before = vsig_open_fds();
    TEST("verify signer: a trust file or directory that is symlinked, a "
         "FIFO, writable, privileged or hardlinked refuses") {
        static const mode_t privileged[] = {04444u, 02444u, 01444u};
        ASSERT(s && before >= 0);
        ASSERT(vsg_path(path, s->etc, ZCL_FRT_VERIFIER_PUB) &&
               vsg_path(extra, s->etc, "extra.pub"));
        ASSERT_STR_EQ(vsig_trust_load(s, &t), VSIG_LOADED);
        ASSERT(t.profile_len == w->profile.n);
        zcl_frt_release(&t);

        /* verifier.pub -> box_signer.pub */
        ASSERT(unlink(path) == 0 && symlink(ZCL_FRT_BOX_PUB, path) == 0);
        ASSERT_STR_EQ(vsig_trust_load(s, &t), ZCL_FRT_WHY_FILE_UNSAFE);
        ASSERT(vsig_all_zero(&t, sizeof(t)));

        /* a FIFO in its place must not block the reader */
        ASSERT(unlink(path) == 0 && mkfifo(path, 0600) == 0);
        ASSERT_STR_EQ(vsig_trust_load(s, &t), ZCL_FRT_WHY_FILE_UNSAFE);
        ASSERT(vsig_all_zero(&t, sizeof(t)));
        ASSERT(unlink(path) == 0);
        ASSERT(vsg_etc_pubkey(s, ZCL_FRT_VERIFIER_PUB, w->pub));

        /* writable by the group, then by the world */
        ASSERT(chmod(path, 0660) == 0);
        ASSERT_STR_EQ(vsig_trust_load(s, &t), ZCL_FRT_WHY_FILE_UNSAFE);
        ASSERT(vsig_all_zero(&t, sizeof(t)));
        ASSERT(chmod(path, 0602) == 0);
        ASSERT_STR_EQ(vsig_trust_load(s, &t), ZCL_FRT_WHY_FILE_UNSAFE);
        ASSERT(vsig_all_zero(&t, sizeof(t)));

        /* setuid, setgid and sticky are no public key's custody */
        for (size_t i = 0; i < sizeof(privileged) / sizeof(privileged[0]);
             i++) {
            ASSERT(chmod(path, privileged[i]) == 0);
            ASSERT_STR_EQ(vsig_trust_load(s, &t), ZCL_FRT_WHY_FILE_UNSAFE);
            ASSERT(vsig_all_zero(&t, sizeof(t)));
        }
        ASSERT(chmod(path, 0644) == 0);

        /* a second link to the same inode */
        ASSERT(link(path, extra) == 0);
        ASSERT_STR_EQ(vsig_trust_load(s, &t), ZCL_FRT_WHY_FILE_UNSAFE);
        ASSERT(vsig_all_zero(&t, sizeof(t)));
        ASSERT(unlink(extra) == 0);

        /* the trust directory itself: group-writable, then setgid */
        ASSERT(chmod(s->etc, 0775) == 0);
        ASSERT_STR_EQ(vsig_trust_load(s, &t), ZCL_FRT_WHY_PATH_UNSAFE);
        ASSERT(vsig_all_zero(&t, sizeof(t)));
        ASSERT(chmod(s->etc, 02755) == 0);
        ASSERT_STR_EQ(vsig_trust_load(s, &t), ZCL_FRT_WHY_PATH_UNSAFE);
        ASSERT(vsig_all_zero(&t, sizeof(t)));
        ASSERT(chmod(s->etc, 0755) == 0);

        /* the pins file: a special bit, or any mode but 0444, is not its
         * custody, whoever else would go on to parse it */
        static const mode_t pin_modes[] = {04444u, 02444u, 01444u, 0400u,
                                           0644u};
        ASSERT(vsg_path(path, s->etc, ZCL_FRT_PINS));
        for (size_t i = 0; i < sizeof(pin_modes) / sizeof(pin_modes[0]);
             i++) {
            ASSERT(chmod(path, pin_modes[i]) == 0);
            ASSERT_STR_EQ(vsig_trust_load(s, &t), ZCL_FRT_WHY_FILE_UNSAFE);
            ASSERT(vsig_all_zero(&t, sizeof(t)));
        }
        ASSERT(chmod(path, 0444) == 0);

        /* nothing above leaked a descriptor, and the site loads again */
        ASSERT_EQ(vsig_open_fds(), before);
        ASSERT_STR_EQ(vsig_trust_load(s, &t), VSIG_LOADED);
        zcl_frt_release(&t);
        PASS();
    } _test_next:;
    free(s);
    return failures;
}

static int vsig_test_trust_tamper(struct vsg_world *w)
{
    int failures = 0;
    struct vsg_state *s = vsig_state(w);
    struct zcl_frt_trust t;
    struct vsg_bytes profile = {0};
    TEST("verify signer: one flipped bit in the profile, its pinned root "
         "or a public key refuses") {
        uint8_t forged[2048], digest[32];
        size_t forged_len = 0;
        ASSERT(s);
        profile.p = malloc(w->profile.n);
        ASSERT(profile.p);
        memcpy(profile.p, w->profile.p, w->profile.n);

        /* the pins file, forged so its profile root differs by one bit: no
         * honest encoder writes that, and the loader refuses it */
        ASSERT(zcl_fr_pins_encode(&w->pins, forged, sizeof(forged),
                                  &forged_len, NULL));
        memcpy(digest, w->pins.profile_args, 32u);
        uint8_t *root = vsig_find(forged, forged_len, digest, 32u);
        ASSERT(root);
        root[31] ^= 0x80u;
        ASSERT(vsg_etc_write(s, ZCL_FRT_PINS, forged, forged_len));
        ASSERT_STR_EQ(vsig_trust_load(s, &t), ZCL_FR_WHY_PROFILE);
        ASSERT(vsig_all_zero(&t, sizeof(t)));
        ASSERT(vsg_etc_pins(s, &w->pins));

        /* the profile: one bit changed, then truncated by one byte */
        profile.p[0] ^= 0x01u;
        ASSERT(vsg_etc_write(s, ZCL_FRT_PROFILE, profile.p, profile.n));
        ASSERT_STR_EQ(vsig_trust_load(s, &t), ZCL_FRT_WHY_PROFILE_MISMATCH);
        ASSERT(vsig_all_zero(&t, sizeof(t)));
        ASSERT(vsg_etc_write(s, ZCL_FRT_PROFILE, w->profile.p,
                             w->profile.n - 1u));
        ASSERT_STR_EQ(vsig_trust_load(s, &t), ZCL_FRT_WHY_PROFILE_MISMATCH);
        ASSERT(vsig_all_zero(&t, sizeof(t)));
        ASSERT(vsg_etc_write(s, ZCL_FRT_PROFILE, w->profile.p,
                             w->profile.n));

        /* the box key one bit from the verifier key is still its own key;
         * equal to it, it is refused */
        uint8_t near[32];
        memcpy(near, w->pub, 32u);
        near[31] ^= 0x01u;
        ASSERT(vsg_etc_pubkey(s, ZCL_FRT_BOX_PUB, near));
        ASSERT_STR_EQ(vsig_trust_load(s, &t), VSIG_LOADED);
        zcl_frt_release(&t);
        ASSERT(vsg_etc_pubkey(s, ZCL_FRT_BOX_PUB, w->pub));
        ASSERT_STR_EQ(vsig_trust_load(s, &t),
                      ZCL_FRT_WHY_VERIFIER_IS_BOX);
        ASSERT(vsig_all_zero(&t, sizeof(t)));

        /* a truncated key file */
        ASSERT(vsg_etc_write(s, ZCL_FRT_BOX_PUB, "ab\n", 3u));
        ASSERT_STR_EQ(vsig_trust_load(s, &t),
                      ZCL_FRT_WHY_PUBKEY_MALFORMED);
        ASSERT(vsig_all_zero(&t, sizeof(t)));
        ASSERT(vsg_etc_pubkey(s, ZCL_FRT_BOX_PUB, w->box_pub));
        ASSERT_STR_EQ(vsig_trust_load(s, &t), VSIG_LOADED);
        zcl_frt_release(&t);
        PASS();
    } _test_next:;
    vsg_bytes_free(&profile);
    free(s);
    return failures;
}

static int vsig_test_trust_reader(struct vsg_world *w)
{
    int failures = 0;
    struct vsg_state *s = vsig_state(w);
    int dir = -1, root = -1;
    TEST("verify signer: the trust reader refuses a name that leaves its "
         "directory and zeroes its outputs on every refusal") {
        uint32_t me = (uint32_t)geteuid();
        struct zcl_frt_custody any_mode = {me, 0u, 4096u};
        struct zcl_frt_custody exact = {me, 0444u, 4096u};
        struct zcl_verify_attest_box_key key;
        uint8_t *bytes = NULL;
        size_t len = 0;
        const char *why = NULL;
        ASSERT(s);
        dir = open(s->etc, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        root = open(s->anchor, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        int before = vsig_open_fds();
        ASSERT(dir >= 0 && root >= 0 && before >= 0);

        /* the installed public key */
        ASSERT(zcl_frt_read_file(dir, ZCL_FRT_VERIFIER_PUB, &any_mode,
                                 &bytes, &len, &why));
        ASSERT(bytes && len == 65u && why == NULL);
        free(bytes);

        /* missing: no buffer, no length, a token */
        bytes = (uint8_t *)&dir;
        len = 4096u;
        ASSERT(!zcl_frt_read_file(dir, "absent.pub", &any_mode, &bytes,
                                  &len, &why));
        ASSERT_STR_EQ(why, ZCL_FRT_WHY_FILE_MISSING);
        ASSERT(bytes == NULL && len == 0u);

        /* through a parent directory, an absolute path, "." or "": the
         * name itself refuses, before any open */
        static const char *const leaving[] = {
            "../z23verify/verifier.pub", "/etc/passwd", ".", ""};
        for (size_t i = 0; i < sizeof(leaving) / sizeof(leaving[0]); i++) {
            bytes = (uint8_t *)&dir;
            len = 4096u;
            why = NULL;
            ASSERT(!zcl_frt_read_file(dir, leaving[i], &any_mode, &bytes,
                                      &len, &why));
            ASSERT_STR_EQ(why, ZCL_FRT_WHY_ARGUMENTS);
            ASSERT(bytes == NULL && len == 0u);
        }

        /* the right bytes under the wrong exact mode */
        bytes = (uint8_t *)&dir;
        len = 4096u;
        ASSERT(!zcl_frt_read_file(dir, ZCL_FRT_VERIFIER_PUB, &exact,
                                  &bytes, &len, &why));
        ASSERT_STR_EQ(why, ZCL_FRT_WHY_FILE_UNSAFE);
        ASSERT(bytes == NULL && len == 0u);

        /* bad arguments */
        bytes = (uint8_t *)&dir;
        len = 4096u;
        ASSERT(!zcl_frt_read_file(dir, ZCL_FRT_VERIFIER_PUB, NULL, &bytes,
                                  &len, &why));
        ASSERT_STR_EQ(why, ZCL_FRT_WHY_ARGUMENTS);
        ASSERT(bytes == NULL && len == 0u);
        /* an invalid descriptor: refused as an argument, with the outputs
         * zeroed although nothing was ever read */
        bytes = (uint8_t *)&dir;
        len = 4096u;
        ASSERT(!zcl_frt_read_fd(-1, &any_mode, &bytes, &len, &why));
        ASSERT_STR_EQ(why, ZCL_FRT_WHY_ARGUMENTS);
        ASSERT(bytes == NULL && len == 0u);

        /* the box key parser leaves a refused output zeroed */
        memset(&key, 0xff, sizeof(key));
        ASSERT(!zcl_frt_box_parse((const uint8_t *)"ab\n", 3u, &key));
        ASSERT(vsig_all_zero(&key, sizeof(key)));
        ASSERT(zcl_frt_box_parse((const uint8_t *)"none\n", 5u, &key));
        ASSERT(key.known && !key.present);

        /* the directory calls stay below their start and take one plain
         * component; the helper closes any descriptor a refusal returns */
        ASSERT_STR_EQ(vsig_step(vsig_dirs_confined(root, me)), "");

        /* nothing above leaked a descriptor */
        ASSERT_EQ(vsig_open_fds(), before);
        vsig_close(&root);
        vsig_close(&dir);
        ASSERT_EQ(vsig_open_fds(), before - 2);
        PASS();
    } _test_next:;
    vsig_close(&root);
    vsig_close(&dir);
    free(s);
    return failures;
}

/* The launcher-walk steps below return NULL, or the step that failed. The
 * site's profile file is `file`, its trust directory `etc`, and `site` the
 * site directory's name below the anchor. */

/* True when the walk refuses `rel`. A descriptor it should never have
 * returned is closed before the caller hears of it. */
static bool vsig_walk_refused(int anchor, const char *rel, bool directory)
{
    int fd = vsg_launcher_open(anchor, rel, directory);
    bool refused = fd < 0;
    vsig_close(&fd);
    return refused;
}

/* A symlinked file, then a symlink as a directory component. */
static const char *vsig_walk_symlinks(int anchor, const char *root,
                                      const char *site, const char *etc)
{
    char item[PATH_MAX], rel[PATH_MAX];
    int n = snprintf(item, sizeof(item), "%s/link.args", etc);
    if (n <= 0 || (size_t)n >= sizeof(item) ||
        symlink(ZCL_FRT_PROFILE, item) != 0)
        return "symlink_file_setup";
    n = snprintf(rel, sizeof(rel), "%s/etc/z23verify/link.args", site);
    if (n <= 0 || (size_t)n >= sizeof(rel) ||
        !vsig_walk_refused(anchor, rel, false))
        return "symlinked_file";
    n = snprintf(item, sizeof(item), "%s/site-link", root);
    if (n <= 0 || (size_t)n >= sizeof(item) || symlink("etc", item) != 0)
        return "symlink_directory_setup";
    return vsig_walk_refused(anchor, "site-link/z23verify", true)
               ? NULL : "symlinked_directory";
}

/* A FIFO where a file is expected must not block the walk. */
static const char *vsig_walk_fifo(int anchor, const char *site,
                                  const char *etc)
{
    char item[PATH_MAX], rel[PATH_MAX];
    if (!vsg_path(item, etc, "fifo.args") || mkfifo(item, 0600) != 0)
        return "fifo_setup";
    int n = snprintf(rel, sizeof(rel), "%s/etc/z23verify/fifo.args", site);
    return n > 0 && (size_t)n < sizeof(rel) &&
                   vsig_walk_refused(anchor, rel, false)
               ? NULL : "fifo";
}

/* The profile file writable by group or world, then 0444 carrying a
 * setuid, setgid or sticky bit: each refuses, and 0444 passes again. */
static const char *vsig_walk_modes(int anchor, const char *rel,
                                   const char *file)
{
    static const mode_t refused[] = {0666u, 0602u, 04444u, 02444u, 01444u};
    const char *step = NULL;
    for (size_t i = 0; !step && i < sizeof(refused) / sizeof(refused[0]);
         i++) {
        if (chmod(file, refused[i]) != 0) step = "mode_setup";
        else if (!vsig_walk_refused(anchor, rel, false))
            step = "unsafe_mode";
    }
    (void)chmod(file, 0444);
    return step ? step
                : vsig_walk_refused(anchor, rel, false) ? "clean_file"
                                                        : NULL;
}

/* A second link to the profile file's inode, then a group-writable or
 * setgid trust directory on the way down. */
static const char *vsig_walk_links(int anchor, const char *rel,
                                   const char *file, const char *etc)
{
    static const mode_t dirs[] = {0775u, 02755u};
    char item[PATH_MAX];
    int n = snprintf(item, sizeof(item), "%s/hard.args", etc);
    if (n <= 0 || (size_t)n >= sizeof(item) || link(file, item) != 0)
        return "hardlink_setup";
    bool refused = vsig_walk_refused(anchor, rel, false);
    (void)unlink(item);
    if (!refused) return "hardlinked_file";
    const char *step = NULL;
    for (size_t i = 0; !step && i < sizeof(dirs) / sizeof(dirs[0]); i++) {
        if (chmod(etc, dirs[i]) != 0) step = "directory_setup";
        else if (!vsig_walk_refused(anchor, rel, false))
            step = "unsafe_directory";
        (void)chmod(etc, 0755);
    }
    return step;
}

/* A parent-relative, "." or empty component on the way down. */
static const char *vsig_walk_off_path(int anchor, const char *site)
{
    static const char *const off[] = {"%s/etc/../etc/z23verify/%s",
                                      "%s/etc/./z23verify/%s",
                                      "%s/etc//z23verify/%s"};
    char rel[PATH_MAX];
    for (size_t i = 0; i < sizeof(off) / sizeof(off[0]); i++) {
        int n = snprintf(rel, sizeof(rel), off[i], site, ZCL_FRT_PROFILE);
        if (n <= 0 || (size_t)n >= sizeof(rel)) return "format";
        if (!vsig_walk_refused(anchor, rel, false)) return "off_path";
    }
    return NULL;
}

static int vsig_test_launcher_walk(struct vsg_world *w)
{
    int failures = 0;
    struct vsg_state *s = vsig_state(w);
    char site[64], file[PATH_MAX], rel[PATH_MAX];
    int anchor = -1, fd = -1;
    TEST("verify signer: the launcher's walk refuses a symlinked, FIFO, "
         "writable, privileged, hardlinked or parent-relative component") {
        const char *step = NULL;
        ASSERT(s);
        anchor = open(w->root, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        int before = vsig_open_fds();
        size_t cut = strlen(w->root) + 1u;
        /* s->etc is w->root/<site>/etc/z23verify */
        int n = snprintf(site, sizeof(site), "%s", s->anchor + cut);
        ASSERT(anchor >= 0 && before >= 0 && n > 0 &&
               (size_t)n < sizeof(site));
        n = snprintf(rel, sizeof(rel), "%s/etc/z23verify/%s", site,
                     ZCL_FRT_PROFILE);
        ASSERT(n > 0 && (size_t)n < sizeof(rel) && vsg_path(file, s->etc,
                                                             ZCL_FRT_PROFILE));

        /* the site directory and its profile file pass */
        fd = vsg_launcher_open(anchor, s->etc + cut, true);
        ASSERT(fd >= 0);
        vsig_close(&fd);
        fd = vsg_launcher_open(anchor, rel, false);
        ASSERT(fd >= 0);
        vsig_close(&fd);
        /* the wrong kind at the leaf, a leading slash, an empty path */
        ASSERT(vsig_walk_refused(anchor, rel, true));
        ASSERT(vsig_walk_refused(anchor, s->etc + cut, false));
        ASSERT(vsig_walk_refused(anchor, s->etc, true));
        ASSERT(vsig_walk_refused(anchor, "", true));

        step = vsig_walk_symlinks(anchor, w->root, site, s->etc);
        ASSERT_STR_EQ(vsig_step(step), "");
        step = vsig_walk_fifo(anchor, site, s->etc);
        ASSERT_STR_EQ(vsig_step(step), "");
        step = vsig_walk_modes(anchor, rel, file);
        ASSERT_STR_EQ(vsig_step(step), "");
        step = vsig_walk_links(anchor, rel, file, s->etc);
        ASSERT_STR_EQ(vsig_step(step), "");
        step = vsig_walk_off_path(anchor, site);
        ASSERT_STR_EQ(vsig_step(step), "");

        /* nothing above leaked a descriptor */
        ASSERT_EQ(vsig_open_fds(), before);
        vsig_close(&anchor);
        ASSERT_EQ(vsig_open_fds(), before - 1);
        PASS();
    } _test_next:;
    vsig_close(&fd);
    vsig_close(&anchor);
    free(s);
    return failures;
}

/* Format `out` from `fmt`; false when it did not fit. */
static bool vsig_fmt(char *out, size_t cap, const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(out, cap, fmt, ap);
    va_end(ap);
    return n > 0 && (size_t)n < cap;
}

/* True when read_exact refuses a fresh descriptor of `rel` and leaves
 * `buf` (cap bytes) and its length cleared. */
static bool vsig_read_refused(int anchor, const char *rel, uint8_t *buf,
                              size_t cap)
{
    size_t len = 7u;
    memset(buf, 0xa5, cap);
    int fd = vsg_launcher_open(anchor, rel, false);
    bool refused = fd >= 0 && !vsg_launcher_read(fd, buf, cap, &len);
    vsig_close(&fd);
    return refused && len == 0u && vsig_all_zero(buf, cap);
}

static int vsig_test_launcher_pins(struct vsg_world *w)
{
    int failures = 0;
    struct vsg_state *s = vsig_state(w);
    char rel[PATH_MAX];
    uint8_t *buf = malloc(65536u);
    int anchor = -1, fd = -1;
    TEST("verify signer: the launcher's pin compare refuses one flipped "
         "bit, and its readers zero their outputs on refusal") {
        uint8_t want[32], flip[32];
        size_t len = 0;
        ASSERT(s && buf);
        zcl_sha3_256(w->profile.p, w->profile.n, want);
        memcpy(flip, want, 32u);
        flip[31] ^= 0x01u;
        anchor = open(w->root, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        int before = vsig_open_fds();
        /* s->etc is w->root/<site>/etc/z23verify */
        const char *etc = s->etc + strlen(w->root) + 1u;
        ASSERT(anchor >= 0 && before >= 0);
        ASSERT(vsig_fmt(rel, sizeof(rel), "%s/%s", etc, ZCL_FRT_PROFILE));

        /* the pinned file passes; the same descriptor, now read to its
         * end, refuses even the right pin, so the flipped bit gets a
         * descriptor of its own */
        fd = vsg_launcher_open(anchor, rel, false);
        ASSERT(fd >= 0);
        ASSERT(vsg_launcher_pin(fd, want));
        ASSERT(!vsg_launcher_pin(fd, want));
        vsig_close(&fd);
        fd = vsg_launcher_open(anchor, rel, false);
        ASSERT(fd >= 0 && !vsg_launcher_pin(fd, flip));
        vsig_close(&fd);
        fd = vsg_launcher_open(anchor, rel, false);
        ASSERT(fd >= 0 && vsg_launcher_pin(fd, want));
        vsig_close(&fd);

        /* a copy truncated by one byte is not the pin */
        ASSERT(vsg_file_replace(s->etc, "trunc.args", w->profile.p,
                                w->profile.n - 1u, 0444u));
        ASSERT(vsig_fmt(rel, sizeof(rel), "%s/trunc.args", etc));
        fd = vsg_launcher_open(anchor, rel, false);
        ASSERT(fd >= 0 && !vsg_launcher_pin(fd, want));
        vsig_close(&fd);

        /* read_exact: the profile file's bytes */
        ASSERT(vsig_fmt(rel, sizeof(rel), "%s/%s", etc, ZCL_FRT_PROFILE));
        memset(buf, 0xa5, 65536u);
        fd = vsg_launcher_open(anchor, rel, false);
        ASSERT(fd >= 0);
        ASSERT(vsg_launcher_read(fd, buf, 65536u, &len));
        ASSERT(len == w->profile.n &&
               memcmp(buf, w->profile.p, len) == 0);

        /* invalid arguments: no descriptor, no buffer, no room or no
         * length: the refusal clears whatever outputs it was given */
        memset(buf, 0xa5, 4096u);
        len = 9u;
        ASSERT(!vsg_launcher_read(-1, buf, 4096u, &len));
        ASSERT(len == 0u && vsig_all_zero(buf, 4096u));
        len = 9u;
        ASSERT(!vsg_launcher_read(fd, buf, 0u, &len));
        ASSERT(len == 0u);
        len = 9u;
        ASSERT(!vsg_launcher_read(fd, NULL, 4096u, &len));
        ASSERT(len == 0u);
        memset(buf, 0xa5, 4096u);
        ASSERT(!vsg_launcher_read(fd, buf, 4096u, NULL));
        ASSERT(vsig_all_zero(buf, 4096u));
        vsig_close(&fd);

        /* an empty and an oversized file: a refusal leaves neither stale
         * bytes nor a length */
        ASSERT(vsg_file_replace(s->etc, "empty.args", "", 0u, 0444u));
        ASSERT(vsg_file_replace(s->etc, "big.args", buf, 4096u, 0444u));
        static const char *const names[] = {"empty.args", "big.args"};
        for (size_t i = 0; i < sizeof(names) / sizeof(names[0]); i++) {
            ASSERT(vsig_fmt(rel, sizeof(rel), "%s/%s", etc, names[i]));
            ASSERT(vsig_read_refused(anchor, rel, buf, 4096u));
        }

        /* a directory descriptor is not a file to read or pin */
        memset(buf, 0xa5, 4096u);
        len = 7u;
        fd = vsg_launcher_open(anchor, etc, true);
        ASSERT(fd >= 0);
        ASSERT(!vsg_launcher_read(fd, buf, 4096u, &len));
        ASSERT(len == 0u && vsig_all_zero(buf, 4096u));
        ASSERT(!vsg_launcher_pin(fd, want));
        vsig_close(&fd);

        /* the tree checker's line: the matching root, then one bit of it */
        char hex[65], other[65], line[512];
        zcl_hex_encode(want, 32u, hex);
        zcl_hex_encode(flip, 32u, other);
        ASSERT(vsig_fmt(line, sizeof(line),
                        "tree_sha3=%s content_sha3=%s namespaces=7\n", hex,
                        hex));
        size_t used = strlen(line);
        ASSERT(vsg_launcher_tree_line(line, used, want));
        ASSERT(!vsg_launcher_tree_line(line, used, flip));
        ASSERT(vsig_fmt(line, sizeof(line),
                        "tree_sha3=%s content_sha3=%s namespaces=7\n", other,
                        hex));
        ASSERT(!vsg_launcher_tree_line(line, used, want));

        /* the matching root one byte short of its frame ("tree_sha3=" +
         * 64 + " content_sha3=" + 64 + " " is 153 bytes): only the short
         * frame refuses it, and the whole frame admits it */
        ASSERT(vsig_fmt(line, sizeof(line),
                        "tree_sha3=%s content_sha3=%s namespaces=7\n", hex,
                        hex));
        ASSERT(!vsg_launcher_tree_line(line, 152u, want));
        ASSERT(vsg_launcher_tree_line(line, 153u, want));
        ASSERT(!vsg_launcher_tree_line(line + 1, used - 1u, want));

        /* the two roots the pins fix by contract, compared by the launcher
         * itself: one flipped bit in either refuses by its token */
        ASSERT_STR_EQ(vsig_step(vsg_launcher_fixed_roots(&w->pins)), "");
        struct zcl_fixed_result_v2_roots drift = w->pins;
        drift.profile_args[31] ^= 0x80u;
        ASSERT_STR_EQ(vsg_launcher_fixed_roots(&drift), ZCL_FR_WHY_PROFILE);
        drift = w->pins;
        drift.environment[31] ^= 0x80u;
        ASSERT_STR_EQ(vsg_launcher_fixed_roots(&drift), ZCL_FR_WHY_ENV);

        /* nothing above leaked a descriptor */
        ASSERT_EQ(vsig_open_fds(), before);
        vsig_close(&anchor);
        ASSERT_EQ(vsig_open_fds(), before - 1);
        PASS();
    } _test_next:;
    vsig_close(&fd);
    vsig_close(&anchor);
    free(buf);
    free(s);
    return failures;
}

/* ── signer: key custody ──────────────────────────────────────────────── */

static int vsig_test_key(struct vsg_world *w)
{
    int failures = 0;
    struct vsg_state *s = vsig_state(w);
    static const uint8_t other[32] = {0x77};
    TEST("verify signer: key custody, box key and pinned key refusals") {
        struct zcl_frs_result out;
        ASSERT(s);
        ASSERT(chmod(s->key_dir, 0700) == 0);
        char seed[PATH_MAX];
        ASSERT(vsg_path(seed, s->key_dir, ZCL_FRS_KEY_NAME));
        ASSERT(chmod(seed, 0440) == 0);
        ASSERT_STR_EQ(vsig_seal(s, true, &out), ZCL_FRS_WHY_KEY_ACCESSIBLE);
        ASSERT(chmod(seed, 0404) == 0);
        ASSERT_STR_EQ(vsig_seal(s, true, &out), ZCL_FRS_WHY_KEY_ACCESSIBLE);
        ASSERT(vsg_file_replace(s->key_dir, ZCL_FRS_KEY_NAME, w->box_seed,
                                32u, 0400u));
        ASSERT_STR_EQ(vsig_seal(s, true, &out), ZCL_FRS_WHY_KEY_IS_BOX);
        ASSERT(vsg_file_replace(s->key_dir, ZCL_FRS_KEY_NAME, other, 32u,
                                0400u));
        ASSERT_STR_EQ(vsig_seal(s, true, &out), ZCL_FRS_WHY_KEY_NOT_PINNED);
        ASSERT(unlink(seed) == 0);
        ASSERT_STR_EQ(vsig_seal(s, true, &out), ZCL_FRS_WHY_KEY_MISSING);
        ASSERT(vsg_file_replace(s->key_dir, ZCL_FRS_KEY_NAME, w->seed, 32u,
                                0400u));
        ASSERT_STR_EQ(vsig_seal(s, true, &out), VSIG_SEALED);
        ASSERT_STR_EQ(vsig_seal(s, true, &out), ZCL_FRS_WHY_STAGING_EXISTS);
        PASS();
    } _test_next:;
    free(s);
    return failures;
}

static int vsig_test_box_pin(struct vsg_world *w)
{
    int failures = 0;
    struct vsg_state *s = vsig_state(w);
    TEST("verify signer: a verifier key equal to the box signer key refuses") {
        struct zcl_frs_result sealed;
        struct zcl_frp_result pub;
        ASSERT(s && vsig_sealed(s, &sealed));
        ASSERT(vsg_etc_pubkey(s, ZCL_FRT_BOX_PUB, w->pub));
        ASSERT_STR_EQ(vsig_seal(s, false, &sealed),
                      ZCL_FRT_WHY_VERIFIER_IS_BOX);
        ASSERT_STR_EQ(vsig_publish(s, sealed.record_sha3, &pub),
                      ZCL_FRT_WHY_VERIFIER_IS_BOX);
        ASSERT(vsg_etc_pubkey(s, ZCL_FRT_BOX_PUB, w->box_pub));
        PASS();
    } _test_next:;
    free(s);
    return failures;
}

/* ── identity ─────────────────────────────────────────────────────────── */

static int vsig_test_identity(struct vsg_world *w)
{
    int failures = 0;
    struct vsg_state *s = vsig_state(w);
    TEST("verify signer: same-UID and production identity refusals") {
        struct zcl_frs_result sealed;
        struct zcl_frp_result pub;
        ASSERT(s);
        struct zcl_frs_fixture sfx = vsg_signer(s);
        sfx.allow_same_uid = false;
        ASSERT_STR_EQ(vsig_seal_with(&sfx, s->pass_launch, &sealed),
                      ZCL_FRS_WHY_SAME_UID);
        sfx = vsg_signer(s);
        sfx.trust.signer_uid += 1u;
        ASSERT_STR_EQ(vsig_seal_with(&sfx, s->pass_launch, &sealed),
                      ZCL_FRS_WHY_UID_MISMATCH);
        ASSERT(vsig_sealed(s, &sealed));
        struct zcl_frp_fixture pfx = vsg_publisher(s);
        pfx.allow_same_uid = false;
        ASSERT_STR_EQ(vsig_publish_with(&pfx, sealed.record_sha3, &pub),
                      ZCL_FRP_WHY_SAME_UID);
        pfx = vsg_publisher(s);
        pfx.trust.publisher_uid += 1u;
        ASSERT_STR_EQ(vsig_publish_with(&pfx, sealed.record_sha3, &pub),
                      ZCL_FRP_WHY_UID_MISMATCH);
        int none[ZCL_FRS_INPUTS] = {-1, -1, -1, -1, -1};
        if (geteuid() != ZCL_FRT_SIGNER_UID) {
            zcl_frs_seal_production(none, &sealed);
            ASSERT_STR_EQ(sealed.reason, ZCL_FRS_WHY_UID_NOT_VERIFIER);
        }
        if (geteuid() != 0) {
            zcl_frp_publish_production(
                "00000000000000000000000000000000"
                "00000000000000000000000000000000", &pub);
            ASSERT_STR_EQ(pub.reason, ZCL_FRP_WHY_ROOT_REQUIRED);
        }
        PASS();
    } _test_next:;
    free(s);
    return failures;
}

/* ── publisher: staging custody ───────────────────────────────────────── */

static int vsig_test_staging_owner(struct vsg_world *w)
{
    int failures = 0;
    struct vsg_state *s = vsig_state(w);
    TEST("verify signer: staging not owned by the signer UID refuses") {
        struct zcl_frs_result sealed;
        struct zcl_frp_result pub;
        ASSERT(s && vsig_sealed(s, &sealed));
        struct zcl_frp_fixture fx = vsg_publisher(s);
        fx.trust.signer_uid += 1u;
        ASSERT_STR_EQ(vsig_publish_with(&fx, sealed.record_sha3, &pub),
                      ZCL_FRP_WHY_STAGING_OWNER);
        ASSERT_STR_EQ(vsig_publish(s, "0000000000000000000000000000000000"
                                         "000000000000000000000000000000",
                                   &pub),
                      ZCL_FRP_WHY_STAGING_MISSING);
        PASS();
    } _test_next:;
    free(s);
    return failures;
}

static int vsig_test_staging_links(struct vsg_world *w)
{
    int failures = 0;
    struct vsg_state *s = vsig_state(w);
    TEST("verify signer: a symlinked staging entry or record refuses") {
        struct zcl_frs_result sealed;
        struct zcl_frp_result pub;
        char entry[PATH_MAX], target[PATH_MAX], dir[PATH_MAX], moved[PATH_MAX];
        ASSERT(s && vsig_sealed(s, &sealed));
        ASSERT(vsig_staged(s, sealed.record_sha3, "object.o", entry));
        ASSERT(vsg_path(target, s->pass_launch, "object.o"));
        ASSERT(unlink(entry) == 0 && symlink(target, entry) == 0);
        ASSERT_STR_EQ(vsig_publish(s, sealed.record_sha3, &pub),
                      ZCL_FRP_WHY_STAGING_ENTRY);
        ASSERT(vsg_path(dir, s->staging, sealed.record_sha3));
        ASSERT(vsg_path(moved, s->staging, "moved"));
        ASSERT(rename(dir, moved) == 0 && symlink(moved, dir) == 0);
        ASSERT_STR_EQ(vsig_publish(s, sealed.record_sha3, &pub),
                      ZCL_FRP_WHY_STAGING_UNSAFE);
        PASS();
    } _test_next:;
    free(s);
    return failures;
}

static int vsig_test_staging_shape(struct vsg_world *w)
{
    int failures = 0;
    struct vsg_state *s = vsig_state(w);
    TEST("verify signer: extra, missing or renamed staging refuses") {
        struct zcl_frs_result sealed;
        struct zcl_frp_result pub;
        char path[PATH_MAX], dir[PATH_MAX], renamed[PATH_MAX];
        char other[ZCL_VERIFY_ATTEST_STORE_KEY_HEX];
        ASSERT(s && vsig_sealed(s, &sealed));
        ASSERT(vsig_staged(s, sealed.record_sha3, "extra.bin", path));
        ASSERT(vsg_path(dir, s->staging, sealed.record_sha3));
        ASSERT(vsg_file_replace(dir, "extra.bin", "x", 1u, 0400u));
        ASSERT_STR_EQ(vsig_publish(s, sealed.record_sha3, &pub),
                      ZCL_FRP_WHY_STAGING_CHILD);
        ASSERT(unlink(path) == 0);
        ASSERT(vsig_staged(s, sealed.record_sha3, "deps.d", path));
        ASSERT(unlink(path) == 0);
        ASSERT_STR_EQ(vsig_publish(s, sealed.record_sha3, &pub),
                      ZCL_FRP_WHY_STAGING_INCOMPLETE);
        ASSERT(vsg_file_replace(dir, "deps.d", w->deps.p, w->deps.n, 0400u));
        memcpy(other, sealed.record_sha3, sizeof(other));
        other[0] = other[0] == '0' ? '1' : '0';
        ASSERT(vsg_path(renamed, s->staging, other));
        ASSERT(rename(dir, renamed) == 0);
        ASSERT_STR_EQ(vsig_publish(s, other, &pub), ZCL_FRP_WHY_RECORD_NAME);
        ASSERT(rename(renamed, dir) == 0);
        ASSERT_STR_EQ(vsig_publish(s, sealed.record_sha3, &pub),
                      VSIG_PUBLISHED);
        PASS();
    } _test_next:;
    free(s);
    return failures;
}

/* ── publisher: receipt binding ───────────────────────────────────────── */

static int vsig_test_receipt_binding(struct vsg_world *w)
{
    int failures = 0;
    struct vsg_state *s = vsig_state(w);
    static uint8_t renonced[VSG_RECEIPT_CAP];
    size_t len = 0;
    TEST("verify signer: a staged or root receipt that differs refuses") {
        struct zcl_frs_result sealed;
        struct zcl_frp_result pub;
        char dir[PATH_MAX];
        ASSERT(s && vsig_sealed(s, &sealed) &&
               vsig_renonce(w, renonced, &len));
        ASSERT(vsg_path(dir, s->staging, sealed.record_sha3));
        ASSERT(vsg_file_replace(dir, "launch.bin", renonced, len, 0400u));
        ASSERT_STR_EQ(vsig_publish(s, sealed.record_sha3, &pub),
                      ZCL_FRP_WHY_ROOT_LAUNCH);
        ASSERT(vsg_file_replace(s->pass_launch, "launch.bin", renonced, len,
                                0444u));
        ASSERT_STR_EQ(vsig_publish(s, sealed.record_sha3, &pub),
                      ZCL_VERIFY_ATTEST_WHY_RECEIPT_MISMATCH);
        ASSERT(!pub.conflict_recorded);
        PASS();
    } _test_next:;
    free(s);
    return failures;
}

/* ── publisher: the store ─────────────────────────────────────────────── */

static int vsig_test_no_clobber(struct vsg_world *w)
{
    int failures = 0;
    struct vsg_state *s = vsig_state(w);
    TEST("verify signer: an existing record directory is kept, not replaced") {
        struct zcl_frs_result sealed;
        struct zcl_frp_result pub, again;
        char attest[PATH_MAX];
        uint8_t before[32], after[32];
        ASSERT(s && vsig_sealed(s, &sealed));
        ASSERT_STR_EQ(vsig_publish(s, sealed.record_sha3, &pub),
                      VSIG_PUBLISHED);
        ASSERT(vsig_stored(s, &pub, "attest.bin", attest));
        ASSERT(vsig_file_hash(attest, before));
        ASSERT_STR_EQ(vsig_publish(s, sealed.record_sha3, &again),
                      ZCL_FRP_WHY_RECORD_EXISTS);
        ASSERT(vsig_file_hash(attest, after));
        ASSERT(memcmp(before, after, 32u) == 0);
        char verdict[128];
        ASSERT(vsig_has_prefix(vsig_lookup(w, s, "clobber", verdict), "hit:"));
        PASS();
    } _test_next:;
    free(s);
    return failures;
}

/* Both records of a conflict live in the key directory the receiver scans,
 * so its admit_set sees them together. */
static bool vsig_key_records(const struct vsg_state *s, const char *key,
                             const char *a, const char *b)
{
    char store[PATH_MAX], dir[PATH_MAX], rec[PATH_MAX];
    struct stat st;
    return vsg_path(store, s->dir, "store") && vsg_path(dir, store, key) &&
           vsg_path(rec, dir, a) && lstat(rec, &st) == 0 &&
           S_ISDIR(st.st_mode) && vsg_path(rec, dir, b) &&
           lstat(rec, &st) == 0 && S_ISDIR(st.st_mode);
}

static int vsig_test_fail_then_pass(struct vsg_world *w)
{
    int failures = 0;
    struct vsg_state *s = vsig_state(w);
    TEST("verify signer: FAIL then PASS publishes both and the receiver "
         "blocks") {
        struct zcl_frs_result fail, pass;
        struct zcl_frp_result pub;
        char verdict[128];
        ASSERT(s);
        ASSERT_STR_EQ(vsig_seal(s, false, &fail), VSIG_SEALED);
        ASSERT(fail.failure && fail.exit_code == 1);
        ASSERT_STR_EQ(vsig_publish(s, fail.record_sha3, &pub),
                      VSIG_PUBLISHED);
        ASSERT(pub.failure && !pub.conflict);
        ASSERT_STR_EQ(vsig_lookup(w, s, "fail-first", verdict),
                      "block:attest_exit_nonzero");
        ASSERT(vsig_sealed(s, &pass));
        ASSERT_STR_EQ(pass.store_key, fail.store_key);
        ASSERT_STR_EQ(vsig_publish(s, pass.record_sha3, &pub),
                      VSIG_PUBLISHED);
        ASSERT(pub.conflict && pub.conflict_recorded);
        ASSERT_STR_EQ(pub.conflict, ZCL_FRP_WHY_CONFLICT_FAIL);
        ASSERT(vsig_key_records(s, pass.store_key, fail.record_sha3,
                                pass.record_sha3));
        ASSERT(vsig_dir_nonempty(s->dir, "conflicts"));
        ASSERT_STR_EQ(vsig_lookup(w, s, "fail-then-pass", verdict),
                      "block:" ZCL_VERIFY_ATTEST_WHY_ELIGIBLE_CONFLICT);
        PASS();
    } _test_next:;
    free(s);
    return failures;
}

static int vsig_test_pass_then_fail(struct vsg_world *w)
{
    int failures = 0;
    struct vsg_state *s = vsig_state(w);
    TEST("verify signer: PASS then FAIL publishes both and the receiver "
         "blocks, never HITs") {
        struct zcl_frs_result fail, pass;
        struct zcl_frp_result pub;
        char verdict[128];
        ASSERT(s && vsig_sealed(s, &pass));
        ASSERT_STR_EQ(vsig_publish(s, pass.record_sha3, &pub),
                      VSIG_PUBLISHED);
        ASSERT(!pub.conflict);
        ASSERT(vsig_has_prefix(vsig_lookup(w, s, "pass-first", verdict),
                               "hit:"));
        ASSERT_STR_EQ(vsig_seal(s, false, &fail), VSIG_SEALED);
        ASSERT_STR_EQ(vsig_publish(s, fail.record_sha3, &pub),
                      VSIG_PUBLISHED);
        ASSERT(pub.failure && pub.conflict && pub.conflict_recorded);
        ASSERT_STR_EQ(pub.conflict, ZCL_FRP_WHY_CONFLICT_PASS);
        ASSERT(vsig_key_records(s, pass.store_key, pass.record_sha3,
                                fail.record_sha3));
        ASSERT(vsig_dir_nonempty(s->dir, "conflicts"));
        ASSERT_STR_EQ(vsig_lookup(w, s, "pass-then-fail", verdict),
                      "block:" ZCL_VERIFY_ATTEST_WHY_ELIGIBLE_CONFLICT);
        PASS();
    } _test_next:;
    free(s);
    return failures;
}

static int vsig_test_lock(struct vsg_world *w)
{
    int failures = 0;
    struct vsg_state *s = vsig_state(w);
    int held = -1;
    TEST("verify signer: a lock held past the deadline refuses") {
        struct zcl_frs_result sealed;
        struct zcl_frp_result pub;
        ASSERT(s && vsig_sealed(s, &sealed));
        held = open(s->lock, O_RDONLY | O_CLOEXEC);
        ASSERT(held >= 0 && flock(held, LOCK_EX | LOCK_NB) == 0);
        struct zcl_frp_fixture fx = vsg_publisher(s);
        fx.lock_deadline_ms = 100u;
        ASSERT_STR_EQ(vsig_publish_with(&fx, sealed.record_sha3, &pub),
                      ZCL_FRP_WHY_LOCK_DEADLINE);
        ASSERT(flock(held, LOCK_UN) == 0);
        ASSERT(chmod(s->lock, 0666) == 0);
        ASSERT_STR_EQ(vsig_publish(s, sealed.record_sha3, &pub),
                      ZCL_FRP_WHY_LOCK_UNSAFE);
        ASSERT(chmod(s->lock, 0644) == 0);
        ASSERT_STR_EQ(vsig_publish(s, sealed.record_sha3, &pub),
                      VSIG_PUBLISHED);
        PASS();
    } _test_next:;
    if (held >= 0) (void)close(held);
    free(s);
    return failures;
}

/* ── failure receipt v2 codec ─────────────────────────────────────────── */

static const char *vsig_failure_encode(const struct zcl_fr_failure *f)
{
    uint8_t bytes[VSG_RECEIPT_CAP];
    size_t len = 0;
    const char *why = NULL;
    return zcl_fr_failure_encode(f, bytes, sizeof(bytes), &len, &why)
               ? "encoded" : (why ? why : "no_reason");
}

static uint8_t *vsig_find(uint8_t *hay, size_t n, const uint8_t *needle,
                          size_t m)
{
    for (size_t i = 0; m <= n && i <= n - m; i++)
        if (memcmp(hay + i, needle, m) == 0) return hay + i;
    return NULL;
}

/* The fixture's failure bytes with compile_exit's u64le value replaced.
 * The field is F("compile_exit") then F(u64le value), value 1 today. */
static const char *vsig_failure_reparse(const struct vsg_world *w,
                                        uint64_t exit_code)
{
    static const uint8_t label[] = {12, 0, 0, 0, 0, 0, 0, 0, 'c', 'o', 'm',
                                    'p', 'i', 'l', 'e', '_', 'e', 'x', 'i',
                                    't', 8, 0, 0, 0, 0, 0, 0, 0};
    uint8_t bytes[VSG_RECEIPT_CAP];
    memcpy(bytes, w->fail.bytes, w->fail.len);
    uint8_t *at = vsig_find(bytes, w->fail.len, label, sizeof(label));
    if (!at || (size_t)(at - bytes) + sizeof(label) + 8u > w->fail.len ||
        at[sizeof(label)] != 1u)
        return "exit_field_not_found";
    for (size_t i = 0; i < 8u; i++)
        at[sizeof(label) + i] = (uint8_t)(exit_code >> (8u * i));
    struct zcl_fr_failure f;
    const char *why = NULL;
    return zcl_fr_failure_parse(bytes, w->fail.len, &f, &why)
               ? "parsed" : (why ? why : "no_reason");
}

static int vsig_test_failure_codec(struct vsg_world *w)
{
    int failures = 0;
    TEST("verify signer: a failure receipt needs exit 1..255 and no object "
         "or depfile digest") {
        struct zcl_fr_failure base, f;
        ASSERT(zcl_fr_failure_parse(w->fail.bytes, w->fail.len, &base, NULL));
        ASSERT_STR_EQ(vsig_failure_encode(&base), "encoded");
        f = base; f.compile_exit = 0u;
        ASSERT_STR_EQ(vsig_failure_encode(&f), ZCL_FR_WHY_FAILURE_EXIT);
        f = base; f.compile_exit = 256u;
        ASSERT_STR_EQ(vsig_failure_encode(&f), ZCL_FR_WHY_FAILURE_EXIT);
        f = base; f.compile_exit = 255u;
        ASSERT_STR_EQ(vsig_failure_encode(&f), "encoded");
        ASSERT_STR_EQ(vsig_failure_reparse(w, 1u), "parsed");
        ASSERT_STR_EQ(vsig_failure_reparse(w, 0u), ZCL_FR_WHY_FAILURE_EXIT);
        ASSERT_STR_EQ(vsig_failure_reparse(w, 256u), ZCL_FR_WHY_FAILURE_EXIT);
        f = base; f.launch.artifacts[0].size = 1u;
        ASSERT_STR_EQ(vsig_failure_encode(&f), ZCL_FR_WHY_FIELD_MALFORMED);
        f = base; f.launch.artifacts[0].sha3[31] = 1u;
        ASSERT_STR_EQ(vsig_failure_encode(&f), ZCL_FR_WHY_FIELD_MALFORMED);
        f = base; f.launch.artifacts[1].size = 1u;
        ASSERT_STR_EQ(vsig_failure_encode(&f), ZCL_FR_WHY_FIELD_MALFORMED);
        f = base; f.launch.artifacts[1].sha3[0] = 1u;
        ASSERT_STR_EQ(vsig_failure_encode(&f), ZCL_FR_WHY_FIELD_MALFORMED);
        PASS();
    } _test_next:;
    return failures;
}

/* ── publisher: a signed FAIL that disagrees with its root receipt ────── */

enum vsig_forge { VSIG_FORGE_EXIT, VSIG_FORGE_RECEIPT, VSIG_FORGE_TARGET,
                  VSIG_FORGE_OBJECT };

static bool vsig_read_file(const char *path, struct vsg_bytes *out)
{
    FILE *f = fopen(path, "rb");
    if (!f) return false;
    out->p = malloc(VSG_RECEIPT_CAP * 8u);
    out->n = out->p ? fread(out->p, 1, VSG_RECEIPT_CAP * 8u, f) : 0u;
    bool ok = out->p && ferror(f) == 0 && feof(f) != 0;
    (void)fclose(f);
    return ok;
}

static void vsig_forge(struct zcl_verify_attest_record *r, enum vsig_forge k,
                       const char *other_target)
{
    if (k == VSIG_FORGE_EXIT) r->exit_code = 2;
    if (k == VSIG_FORGE_RECEIPT) r->binding.receipt_sha3[0] ^= 0x01u;
    if (k == VSIG_FORGE_TARGET)
        r->binding.target = (struct zcl_verify_attest_text){
            other_target, strlen(other_target)};
    if (k == VSIG_FORGE_OBJECT) r->obj_sha3[0] ^= 0x01u;
}

/* Re-sign the signer's own staged FAIL with one field changed, with the
 * pinned verifier key, and stage it under its new record name. */
static bool vsig_stage_forged(const struct vsg_world *w,
                              const struct vsg_state *s, const char *record,
                              enum vsig_forge k, char out[65])
{
    char attest[PATH_MAX], dir[PATH_MAX], target[ZCL_FR_TARGET_LEN + 1u];
    struct vsg_bytes bytes = {0};
    struct zcl_verify_attest_signed parsed;
    uint8_t *sealed = NULL;
    size_t sealed_len = 0;
    test_vc_target(target, 'b');
    bool ok = vsig_staged(s, record, "attest.bin", attest) &&
              vsig_read_file(attest, &bytes) &&
              zcl_verify_attest_parse(bytes.p, bytes.n, &parsed, NULL);
    if (ok) {
        vsig_forge(&parsed.record, k, target);
        ok = zcl_verify_attest_seal(&parsed.record, w->seed, &sealed,
                                    &sealed_len, NULL);
    }
    if (ok) vsg_hex(sealed, sealed_len, out);
    ok = ok && vsg_path(dir, s->staging, out) && mkdir(dir, 0700) == 0 &&
         vsg_file_replace(dir, "attest.bin", sealed, sealed_len, 0400u) &&
         vsg_file_replace(dir, "launch.bin", w->fail.bytes, w->fail.len,
                          0400u) &&
         vsg_file_replace(dir, "stderr.bin", VSG_FAIL_STDERR,
                          sizeof(VSG_FAIL_STDERR) - 1u, 0400u);
    free(sealed);
    vsg_bytes_free(&bytes);
    return ok;
}

static int vsig_test_failure_binding(struct vsg_world *w)
{
    int failures = 0;
    struct vsg_state *s = vsig_state(w);
    static const struct {
        enum vsig_forge kind;
        const char *why;
    } cases[] = {
        {VSIG_FORGE_EXIT, ZCL_FRP_WHY_FAILURE_EXIT},
        {VSIG_FORGE_RECEIPT, ZCL_VERIFY_ATTEST_WHY_RECEIPT_MISMATCH},
        {VSIG_FORGE_TARGET, ZCL_VERIFY_ATTEST_WHY_TARGET_MISMATCH},
        {VSIG_FORGE_OBJECT, ZCL_VERIFY_ATTEST_WHY_OBJ_MISMATCH},
    };
    TEST("verify signer: a signed FAIL that disagrees with its root failure "
         "receipt refuses") {
        struct zcl_frs_result fail;
        struct zcl_frp_result pub;
        char forged[65];
        ASSERT(s);
        ASSERT_STR_EQ(vsig_seal(s, false, &fail), VSIG_SEALED);
        for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
            ASSERT(vsig_stage_forged(w, s, fail.record_sha3, cases[i].kind,
                                     forged));
            ASSERT_STR_EQ(vsig_publish(s, forged, &pub), cases[i].why);
        }
        ASSERT_STR_EQ(vsig_publish(s, fail.record_sha3, &pub), VSIG_PUBLISHED);
        PASS();
    } _test_next:;
    free(s);
    return failures;
}

typedef int (*vsig_case)(struct vsg_world *w);

int test_verify_signer(void)
{
    static const vsig_case cases[] = {
        vsig_test_rehearsal,      vsig_test_developer_uid,
        vsig_test_receipt_custody,
        vsig_test_artifact_swap,  vsig_test_trust_drift,
        vsig_test_trust_custody,  vsig_test_trust_tamper,
        vsig_test_trust_reader,   vsig_test_launcher_walk,
        vsig_test_launcher_pins,
        vsig_test_key,            vsig_test_box_pin,
        vsig_test_identity,       vsig_test_staging_owner,
        vsig_test_staging_links,  vsig_test_staging_shape,
        vsig_test_receipt_binding, vsig_test_no_clobber,
        vsig_test_fail_then_pass, vsig_test_pass_then_fail,
        vsig_test_lock,           vsig_test_failure_codec,
        vsig_test_failure_binding,
        vsig_test_worker_failure, vsig_test_worker_output_paths,
    };
    int failures = 0;
    struct vsg_world *w = calloc(1u, sizeof(*w));
    TEST("verify signer: fixture world from the real worker") {
        ASSERT(w);
        ASSERT(zcl_verify_attest_test_override_compiled());
        ASSERT(vsg_world_make(w));
        PASS();
    } _test_next:;
    for (size_t i = 0; !failures && i < sizeof(cases) / sizeof(cases[0]); i++)
        failures += cases[i](w);
    if (w) vsg_world_free(w);
    free(w);
    return failures;
}
#endif
