/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * Acceptance bar for ops.host.gc (tools/command/native_ops_host_gc.c over
 * the engine in tools/command/host_gc_sweep.c): the janitor never deletes work.
 *
 * Three real `git worktree add` generations in a throwaway repository under
 * test-tmp, each in one state the engine must respect:
 *
 *   gen-inuse    a live child process whose cwd is inside it   -> KEPT in_use
 *   gen-locked   `git worktree lock`                           -> KEPT locked
 *   gen-orphan   neither, and back-dated past the age floor    -> REAPED
 *
 * Both keeps are younger than the floor, so the class labels are asserted,
 * not just totals. A dry run changes nothing; an apply reclaims only the
 * orphan; every leaf in the engine's protected-tree table (including the two
 * live datadir names, reached only through the table) is refused by name
 * under a throwaway fixture home; a directory holding blk*.dat is refused by
 * contents.
 *
 * It also never abandons space: `git worktree remove` unregisters a worktree
 * even if the directory survives, so one generation git leaves behind must
 * be finished off (reclaimed, refusals empty), and one whose parent is
 * read-only must appear in refusals[] by name.
 */

#include "test/test_core.h"

#include "command/host_gc_sweep.h"
#include "command/build_admit.h"
#include "command/native_command.h"
#include "json/json.h"
#include "util/spawn.h"
#include "util/file_tree_ops.h"
#include "util/path_util.h"
#include "platform/os_proc.h"

#include <fcntl.h>
#include <locale.h>
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <time.h>
#include <sys/wait.h>
#include <unistd.h>

enum { HGT_PATH = 512, HGT_OUT = 8192 };

static const char *const hgt_git_vars[] = {"GIT_DIR", "GIT_COMMON_DIR", "GIT_WORK_TREE",
    "GIT_INDEX_FILE", "GIT_OBJECT_DIRECTORY", "GIT_ALTERNATE_OBJECT_DIRECTORIES"};
struct hgt_env { char *value[6]; bool present[6]; size_t captured; };
static bool hgt_env_clear(struct hgt_env *saved)
{
    memset(saved, 0, sizeof(*saved));
    for (size_t i = 0; i < 6; ++i) {
        const char *v = getenv(hgt_git_vars[i]);
        saved->present[i] = v != NULL;
        if (v && !(saved->value[i] = strdup(v))) return false;
        ++saved->captured;
    }
    for (size_t i = 0; i < 6; ++i) if (unsetenv(hgt_git_vars[i])) return false;
    return true;
}
static bool hgt_env_restore(struct hgt_env *saved)
{
    bool ok = true;
    for (size_t i = 0; i < saved->captured; ++i) {
        if (saved->present[i] && saved->value[i]) {
            if (setenv(hgt_git_vars[i], saved->value[i], 1)) ok = false;
        } else if (!saved->present[i] && unsetenv(hgt_git_vars[i])) ok = false;
        free(saved->value[i]);
    }
    return ok;
}

/* git through the same bounded capture seam the engine uses: no shell
 * string anywhere in this fixture either. */
static bool hgt_git(const char *dir, const char *const *args)
{
    const char *argv[24];
    size_t n = 0;
    char out[HGT_OUT];
    argv[n++] = "git";
    if (dir && dir[0]) {
        argv[n++] = "-C";
        argv[n++] = dir;
    }
    for (size_t i = 0; args[i]; i++) {
        if (n + 1 >= sizeof(argv) / sizeof(argv[0]))
            return false;
        argv[n++] = args[i];
    }
    argv[n] = NULL;
    return zcl_spawn_capture(argv, out, sizeof(out), 60000) == 0;
}

static bool hgt_exists(const char *path)
{
    struct stat st;
    return stat(path, &st) == 0;
}

static bool hgt_write(const char *path, const char *text)
{
    FILE *f = fopen(path, "wb");
    if (!f)
        return false;
    if (fputs(text, f) == EOF) {
        (void)fclose(f);
        return false;
    }
    return fclose(f) == 0;
}

/* A repository with exactly one commit. Identity and signing are pinned on
 * the command line so a global gitconfig cannot decide whether the fixture
 * builds. The committed .gitignore lets a generation carry build output and
 * a vendored dependency and still be git-clean. */
static bool hgt_make_repo(const char *repo)
{
    static const char *const init[] = { "init", "-q", "-b", "main", NULL };
    static const char *const add[] = { "add", "-A", NULL };
    static const char *const commit[] = {
        "-c", "user.name=z23-test", "-c", "user.email=z23@example.invalid",
        "-c", "commit.gpgsign=false", "commit", "-q", "--allow-empty",
        "-m", "fixture", NULL };
    static const char *const origin[] = { "update-ref",
                                          "refs/remotes/origin/main", "HEAD",
                                          NULL };
    char seed[HGT_PATH];
    char ignore[HGT_PATH];
    if (mkdir(repo, 0700) != 0 || !hgt_git(repo, init))
        return false;
    (void)snprintf(seed, sizeof(seed), "%s/seed.txt", repo);
    (void)snprintf(ignore, sizeof(ignore), "%s/.gitignore", repo);
    if (!hgt_write(seed, "fixture\n") ||
        !hgt_write(ignore, "out/\nvendor/\nbuild/\n"))
        return false;
    return hgt_git(repo, add) && hgt_git(repo, commit) &&
           hgt_git(repo, origin);
}

static bool hgt_add_gen(const char *repo, const char *pool, const char *name,
                        char *out, size_t cap)
{
    const char *args[8];
    if ((size_t)snprintf(out, cap, "%s/%s", pool, name) >= cap)
        return false;
    args[0] = "worktree";
    args[1] = "add";
    args[2] = "--detach";
    args[3] = "-q";
    args[4] = out;
    args[5] = "HEAD";
    args[6] = NULL;
    return hgt_git(repo, args);
}

/* Back-date a directory past the age floor. The engine reads mtime, so
 * moving mtime is the whole fixture. */
static bool hgt_backdate(const char *path, int hours)
{
    struct timespec ts[2];
    struct stat st;
    if (stat(path, &st) != 0)
        return false;
    ts[0].tv_sec = st.st_atime;
    ts[0].tv_nsec = 0;
    ts[1].tv_sec = st.st_mtime - (time_t)hours * 3600;
    ts[1].tv_nsec = 0;
    return utimensat(AT_FDCWD, path, ts, 0) == 0;
}

/* A live process sitting in `dir`. It never returns into harness code: the
 * child chdirs and parks until the parent kills it by its exact pid. */
static bool hgt_child_ready(int fd)
{
    char byte = 0;
    ssize_t n;
    do { n = read(fd, &byte, 1); } while (n < 0 && errno == EINTR);
    close(fd);
    return n == 1 && byte == 'R';
}

static pid_t hgt_occupy_mode(const char *dir, bool fd_only)
{
    int ready[2];
    if (pipe(ready) != 0) return -1;
    pid_t pid = fork();
    if (pid == 0) {
        close(ready[0]);
        if (fd_only) {
            char file[HGT_PATH];
            (void)snprintf(file, sizeof(file), "%s/out/held", dir);
            if (chdir("/") != 0 || open(file, O_RDONLY) < 0) _exit(2);
        } else if (chdir(dir) != 0) _exit(2);
        if (write(ready[1], "R", 1) != 1) _exit(3);
        close(ready[1]);
        for (;;) pause();
    }
    close(ready[1]);
    bool ready_child = hgt_child_ready(ready[0]);
    if (pid > 0 && ready_child) return pid;
    if (pid > 0) { kill(pid, SIGKILL); waitpid(pid, NULL, 0); }
    return -1;
}

static pid_t hgt_occupy(const char *dir)
{
    return hgt_occupy_mode(dir, false);
}

/* A generation shaped like a finished dev proof: a build-complete marker
 * naming a build identity and the time the build finished. `ident` stands
 * in for all four identity digests at once; only equality matters. */
static bool hgt_add_donor(const char *repo, const char *pool, const char *name,
                          const char *ident, int completed, char *out,
                          size_t cap)
{
    char build[HGT_PATH + 16], marker[HGT_PATH + 64], body[1024];
    if (!hgt_add_gen(repo, pool, name, out, cap))
        return false;
    (void)snprintf(build, sizeof(build), "%s/build", out);
    (void)snprintf(marker, sizeof(marker), "%s/.proof-build-complete", build);
    (void)snprintf(body, sizeof(body),
                   "zcl.proof_build_complete.v1\nroot=%s\nlocal=%s\n"
                   "base=base\ncompleted=%d\ncompiler=%s\nflags=%s\n"
                   "environment=%s\nbuild_graph=%s\n",
                   repo, name, completed, ident, ident, ident, ident);
    return mkdir(build, 0700) == 0 && hgt_write(marker, body) &&
           hgt_backdate(out, 48);
}

static const struct host_gc_class *hgt_class(const struct host_gc_report *r,
                                             const char *name)
{
    for (size_t i = 0; i < r->nclasses; i++)
        if (strcmp(r->classes[i].name, name) == 0)
            return &r->classes[i];
    return NULL;
}

static const char *hgt_refusal(const struct host_gc_report *r,
                               const char *path)
{
    for (size_t i = 0; i < r->nrefusals; i++)
        if (strcmp(r->refusals[i].path, path) == 0)
            return r->refusals[i].reason;
    return NULL;
}

static void hgt_seed_request(struct host_gc_request *req, const char *pool)
{
    const char *home = getenv("HOME");
    memset(req, 0, sizeof(*req));
    req->floor_hours = HOST_GC_DEFAULT_FLOOR_HOURS;
    (void)snprintf(req->home, sizeof(req->home), "%s", home ? home : "/");
    (void)snprintf(req->pools[0].name, sizeof(req->pools[0].name), "z23p");
    (void)snprintf(req->pools[0].path, sizeof(req->pools[0].path), "%s", pool);
    req->npools = 1;
    /* Inventory completeness is deterministic here; actual native cwd/fd
     * protection is qualified separately with acknowledged child processes. */
    (void)snprintf(req->proc_root, sizeof(req->proc_root), "%s/.hgt-proc", pool);
    (void)mkdir(req->proc_root, 0700);
    char occupied[HGT_PATH], procdir[HGT_PATH], fddir[HGT_PATH], cwd[HGT_PATH];
    (void)snprintf(occupied, sizeof(occupied), "%s/gen-inuse", pool);
    if (hgt_exists(occupied)) {
        (void)snprintf(procdir, sizeof(procdir), "%s/1", req->proc_root);
        (void)mkdir(procdir, 0700);
        (void)snprintf(fddir, sizeof(fddir), "%s/fd", procdir);
        (void)mkdir(fddir, 0700);
        (void)snprintf(cwd, sizeof(cwd), "%s/cwd", procdir);
        (void)unlink(cwd);
        if (symlink(occupied, cwd) != 0)
            fprintf(stderr, "hgt_seed_request: symlink %s -> %s: %s\n", cwd, occupied,
                    strerror(errno));
    }

}

/* Exercise the advertised command boundary; every request is an explicit dry run. */
static bool hgt_handle_roots(const struct json_value *roots,
                             struct zcl_command_reply *reply)
{
    struct json_value input;
    json_init(&input);
    json_set_object(&input);
    zcl_command_reply_init(reply, "zcl.host_gc.v1");
    bool ok = json_push_kv_bool(&input, "apply", false) &&
              json_push_kv(&input, "roots", roots);
    if (ok) {
        struct zcl_command_request request = { .input = &input };
        zcl_native_handle_ops_host_gc(&request, reply);
    }
    json_free(&input);
    return ok;
}

static bool hgt_root_report_matches(const struct zcl_command_reply *reply,
                                    const char *pool, const char *expected)
{
    const struct json_value *classes = json_get(&reply->data, "classes");
    const struct json_value *row = json_at(classes, 0);
    const struct json_value *apply = json_get(&reply->data, "apply");
    const struct json_value *reclaimed =
        json_get(json_get(&reply->data, "totals"), "bytes_reclaimed");
    return reply->status == ZCL_COMMAND_STATUS_PASSED &&
        reply->exit_code == ZCL_COMMAND_EXIT_OK &&
        classes && classes->type == JSON_ARR && json_size(classes) == 1 &&
        !strcmp(json_get_str(json_get(row, "path")), pool) &&
        !strcmp(json_get_str(json_get(row, "class")), expected) &&
        apply && apply->type == JSON_BOOL && !json_get_bool(apply) &&
        reclaimed && reclaimed->type == JSON_INT && json_get_int(reclaimed) == 0;
}

static bool hgt_valid_root(const char *pool, unsigned form)
{
    struct json_value roots, element;
    json_init(&roots); json_set_array(&roots);
    json_init(&element);
    bool built = true;
    if (form == 0) {
        json_set_str(&element, pool);
    } else {
        json_set_object(&element);
        built = json_push_kv_str(&element, "path", pool);
        if (form == 1 || form == 3)
            built = built && json_push_kv_str(&element, "class",
                                             form == 1 ? "selected-pool" : "");
    }
    built = built && json_push_back(&roots, &element);
    struct zcl_command_reply reply;
    bool called = hgt_handle_roots(&roots, &reply);
    const char *expected = form == 1 ? "selected-pool" : "pool";
    bool ok = built && called && hgt_root_report_matches(&reply, pool, expected);
    zcl_command_reply_free(&reply);
    json_free(&roots); json_free(&element);
    return ok;
}

static bool hgt_invalid_roots(const char *text)
{
    struct json_value roots;
    json_init(&roots);
    if (!json_read(&roots, text, strlen(text))) {
        json_free(&roots);
        return false;
    }
    struct zcl_command_reply reply;
    bool called = hgt_handle_roots(&roots, &reply);
    bool ok = called && reply.status == ZCL_COMMAND_STATUS_FAILED &&
        reply.exit_code == ZCL_COMMAND_EXIT_INVALID &&
        !strcmp(reply.error.code, "host_gc.roots_invalid") &&
        !reply.error.mutated;
    zcl_command_reply_free(&reply);
    json_free(&roots);
    return ok;
}

#if defined(__APPLE__)
static void hgt_count_path(const char *path, void *opaque)
{
    (void)path;
    (*(unsigned *)opaque)++;
}

static int hgt_vnode_error_tests(const char *pool, const char *orphan)
{
    int failures = 0;
    int fd = -1;
    TEST("host gc: live vnode ENOENT is incomplete and cannot authorize apply") {
        char path[HGT_PATH];
        (void)snprintf(path, sizeof(path), "%s/out/held", orphan);
        fd = open(path, O_RDONLY);
        ASSERT(fd >= 0);
        uint64_t pid = os_proc_current_pid();
        unsigned observations = 0;
        /* A complete own-process baseline makes this targeted refusal
         * independent of ambient permission failures on other processes. */
        ASSERT(os_proc_test_visit_pid_paths(pid, hgt_count_path, &observations));
        ASSERT(observations > 0);
        os_proc_test_path_vnode_error(pid, fd, ENOENT);
        bool complete = os_proc_test_visit_pid_paths(pid, hgt_count_path, &observations);
        ASSERT(os_proc_test_path_vnode_error_seen());
        ASSERT(!complete && fcntl(fd, F_GETFD) >= 0);
        struct host_gc_request req;
        struct host_gc_report report;
        hgt_seed_request(&req, pool);
        req.proc_root[0] = '\0';
        req.apply = true;
        os_proc_test_path_vnode_error(pid, fd, ENOENT);
        ASSERT(host_gc_run(&req, &report));
        ASSERT(os_proc_test_path_vnode_error_seen());
        const struct host_gc_class *cls = hgt_class(&report, "z23p");
        ASSERT(cls != NULL && cls->bytes_reclaimed == 0);
        const char *reason = hgt_refusal(&report, orphan);
        ASSERT(reason != NULL && strcmp(reason, "process_inventory_incomplete") == 0);
        ASSERT(hgt_exists(orphan));
        PASS();
    }
_test_next:
    os_proc_test_path_vnode_error(0, -1, 0);
    if (fd >= 0) close(fd);
    return failures;
}

static bool hgt_native_truncation_refused(void)
{
    unsigned observations = 0;
    os_proc_test_path_capacity(1);
    bool complete = os_proc_visit_paths(hgt_count_path, &observations);
    os_proc_test_path_capacity(0);
    return !complete;
}
#endif

static int hgt_inventory_tests(const char *pool, const char *inuse,
                                const char *locked, const char *orphan)
{
    int failures = 0;
    pid_t fd_child = -1;
    TEST("host gc: native cwd/fd observations and incomplete inventory retain work") {
        struct host_gc_request req;
        struct host_gc_report report;
        hgt_seed_request(&req, pool);
        req.proc_root[0] = '\0';
        ASSERT(host_gc_run(&req, &report));
        const struct host_gc_class *cls = hgt_class(&report, "z23p");
        ASSERT(cls != NULL && cls->in_use == 1);
        ASSERT(hgt_exists(inuse));
        char out[HGT_PATH], held[HGT_PATH];
        (void)snprintf(out, sizeof(out), "%s/out", orphan);
        (void)snprintf(held, sizeof(held), "%s/held", out);
        ASSERT(mkdir(out, 0700) == 0);
        ASSERT(hgt_write(held, "held\n"));
        ASSERT(hgt_backdate(orphan, 48));
        fd_child = hgt_occupy_mode(orphan, true);
        ASSERT(fd_child > 0);
        req.apply = true;
        ASSERT(host_gc_run(&req, &report));
        cls = hgt_class(&report, "z23p");
        ASSERT(cls != NULL && cls->in_use == 2);
        ASSERT(cls->bytes_reclaimed == 0);
        ASSERT(hgt_exists(inuse) && hgt_exists(orphan) && hgt_exists(locked));
        ASSERT(kill(fd_child, SIGKILL) == 0);
        ASSERT(waitpid(fd_child, NULL, 0) == fd_child);
        fd_child = -1;
        req.apply = false;
        ASSERT(host_gc_run(&req, &report));
        cls = hgt_class(&report, "z23p");
        ASSERT(cls != NULL && cls->in_use == 1);
        hgt_seed_request(&req, pool);
        char synthetic[HGT_PATH];
        (void)snprintf(synthetic, sizeof(synthetic), "%s/1/cwd", req.proc_root);
        ASSERT(unlink(synthetic) == 0);
        char sibling[HGT_PATH];
        (void)snprintf(sibling, sizeof(sibling), "%s-other", inuse);
        ASSERT(symlink(sibling, synthetic) == 0);
        ASSERT(host_gc_run(&req, &report));
        cls = hgt_class(&report, "z23p");
        ASSERT(cls != NULL && cls->in_use == 0);
        /* Missing explicit inventory is deterministic even for privileged
         * test runners; no chmod-based permission assumption. */
        (void)snprintf(req.proc_root, sizeof(req.proc_root), "%s/no-inventory", pool);
        req.apply = true;
        ASSERT(host_gc_run(&req, &report));
        cls = hgt_class(&report, "z23p");
        ASSERT(cls != NULL && cls->need_review == 1 && cls->bytes_reclaimed == 0);
        const char *reason = hgt_refusal(&report, orphan);
        ASSERT(reason != NULL && strcmp(reason, "process_inventory_incomplete") == 0);
        ASSERT(hgt_exists(orphan));
#if defined(__APPLE__)
        ASSERT(hgt_native_truncation_refused());
#endif
        PASS();
    }
_test_next:
    if (fd_child > 0) { kill(fd_child, SIGKILL); waitpid(fd_child, NULL, 0); }
    return failures;
}

static int hgt_handler_tests(const char *pool, const char *inuse,
                              const char *locked, const char *orphan)
{
    int failures = 0;

    TEST("host gc: command accepts typed roots and preserves dry-run class/path") {
        for (unsigned form = 0; form < 4; form++)
            ASSERT(hgt_valid_root(pool, form));
        ASSERT(hgt_exists(inuse) && hgt_exists(locked) && hgt_exists(orphan));
        PASS();
    }

    TEST("host gc: command refuses malformed roots, fields and pool counts") {
        static const char *const invalid[] = {
            "[]", "null", "false", "1", "\"/unused\"",
            "{\"path\":\"/unused\"}",
            "[null]", "[false]", "[1]", "[[]]",
            "[\"\"]", "[\"relative\"]", "[{}]",
            "[{\"path\":null}]", "[{\"path\":false}]",
            "[{\"path\":1}]", "[{\"path\":[]}]",
            "[{\"path\":{}}]", "[{\"path\":\"\"}]",
            "[{\"path\":\"relative\"}]",
            "[{\"path\":\"/unused\",\"class\":null}]",
            "[{\"path\":\"/unused\",\"class\":false}]",
            "[{\"path\":\"/unused\",\"class\":1}]",
            "[{\"path\":\"/unused\",\"class\":[]}]",
            "[{\"path\":\"/unused\",\"class\":{}}]",
            ("[\"/unused\",\"/unused\",\"/unused\",\"/unused\","
             "\"/unused\",\"/unused\",\"/unused\",\"/unused\",\"/unused\"]"),
        };
        for (size_t i = 0; i < sizeof(invalid)/sizeof(invalid[0]); i++) {
            bool refused = hgt_invalid_roots(invalid[i]);
            if (!refused)
                fprintf(stderr, "host gc malformed roots case %zu: %s\n", i, invalid[i]);
            ASSERT(refused);
        }
        ASSERT(hgt_exists(inuse) && hgt_exists(locked) && hgt_exists(orphan));
        PASS();
    }

_test_next:;
    return failures;
}

/* ---------------------------------------------- clean-only removal rules
 *
 * One repository whose only commit is origin/main and six registered
 * generations, all back-dated:
 *
 *   reach   clean, HEAD is origin/main            -> removed
 *   uniq    clean, HEAD in no other ref           -> pinned under wt, removed
 *   dmod    tracked file modified                 -> kept, listed
 *   duntr   untracked file                        -> kept, listed
 *   dnest   untracked nested repository           -> kept, listed
 *   unit    clean and reachable, named by %h unit -> kept in_use
 */

enum { HGT_OLD_HOURS = 300 };

static bool hgt_out(const char *dir, const char *const *args, char *out,
                    size_t cap)
{
    const char *argv[24];
    size_t n = 0;
    argv[n++] = "git";
    argv[n++] = "-C";
    argv[n++] = dir;
    for (size_t i = 0; args[i] && n + 1 < sizeof(argv) / sizeof(argv[0]); i++)
        argv[n++] = args[i];
    argv[n] = NULL;
    out[0] = '\0';
    return zcl_spawn_capture(argv, out, cap, 60000) == 0;
}

static bool hgt_file_equal(const char *path, const unsigned char *before, size_t size)
{
    unsigned char after[8192];
    FILE *f = fopen(path, "rb");
    if (!f) return false;
    size_t n = fread(after, 1, sizeof(after), f);
    bool ok = !ferror(f) && feof(f) && n == size && !memcmp(before, after, n);
    return fclose(f) == 0 && ok;
}
struct hgt_script_fixture {
    char repo[HGT_PATH], pool[HGT_PATH], wt[HGT_PATH], gitdir[HGT_PATH];
    char index[HGT_PATH], objects[HGT_PATH], scratch[HGT_PATH];
    char guard[HGT_PATH], guard_log[HGT_PATH];
    char before_list[HGT_OUT];
    unsigned char before_index[8192];
    size_t index_size;
};

static bool hgt_script_paths(struct hgt_script_fixture *f, const char *tmp)
{
    return snprintf(f->repo, sizeof f->repo, "%s/foreign", tmp) < (int)sizeof f->repo &&
        snprintf(f->pool, sizeof f->pool, "%s/foreign-pool", tmp) < (int)sizeof f->pool &&
        snprintf(f->gitdir, sizeof f->gitdir, "%s/.git", f->repo) < (int)sizeof f->gitdir &&
        snprintf(f->index, sizeof f->index, "%s/index", f->gitdir) < (int)sizeof f->index &&
        snprintf(f->objects, sizeof f->objects, "%s/objects", f->gitdir) < (int)sizeof f->objects &&
        snprintf(f->scratch, sizeof f->scratch, "%s/script-scratch", tmp) < (int)sizeof f->scratch &&
        snprintf(f->guard, sizeof f->guard, "%s/delegate-guard", tmp) < (int)sizeof f->guard &&
        snprintf(f->guard_log, sizeof f->guard_log, "%s/delegate-guard.log", tmp) < (int)sizeof f->guard_log;
}

static bool hgt_script_guard(const struct hgt_script_fixture *f)
{
    FILE *src = fopen("tools/scripts/worktree_gc.sh", "r");
    FILE *dst = fopen(f->guard, "w");
    char line[2048]; bool found = false, ok = src && dst;
    if (ok && fputs("#!/bin/sh\nprintf 'called\\n' >> \"$HGT_DELEGATE_GUARD\"\nexit 0\n", dst) == EOF) ok = false;
    while (ok && fgets(line, sizeof line, src)) {
        if (strncmp(line, "PROTECTED_NAMES=\"", 17)) continue;
        found = fputs(line, dst) != EOF;
        break;
    }
    if (src && fclose(src)) ok = false;
    if (dst && fclose(dst)) ok = false;
    return ok && found && chmod(f->guard, 0700) == 0;
}

static bool hgt_script_worktree_intact(const struct hgt_script_fixture *f)
{
    char seed[HGT_PATH], status[HGT_OUT];
    static const unsigned char expected[] = "fixture\n";
    const char *const args[] = {"--no-optional-locks", "status", "--porcelain",
                               "--untracked-files=all", NULL};
    if ((size_t)snprintf(seed, sizeof seed, "%s/seed.txt", f->wt) >= sizeof seed)
        return false;
    return hgt_file_equal(seed, expected, sizeof expected - 1) &&
           hgt_out(f->wt, args, status, sizeof status) && status[0] == '\0';
}

static bool hgt_script_prepare(struct hgt_script_fixture *f, const char *tmp)
{
    const char *const list[] = {"worktree", "list", "--porcelain", NULL};
    if (!hgt_script_paths(f, tmp) || !hgt_make_repo(f->repo) ||
        mkdir(f->pool, 0700) || mkdir(f->scratch, 0700) ||
        !hgt_add_gen(f->repo, f->pool, "foreign-wt", f->wt, sizeof f->wt) ||
        !hgt_out(f->repo, list, f->before_list, sizeof f->before_list) ||
        !hgt_script_guard(f)) return false;
    FILE *index = fopen(f->index, "rb");
    if (!index) return false;
    f->index_size = fread(f->before_index, 1, sizeof f->before_index, index);
    bool ok = !ferror(index) && feof(index);
    return fclose(index) == 0 && ok && hgt_script_worktree_intact(f);
}

static bool hgt_script_run(void)
{
    char output[65536];
    const char *argv[] = {"tools/scripts/host_gc_selftest.sh", NULL};
    int rc = zcl_spawn_capture(argv, output, sizeof output, 180000);
    bool ok = rc == 0 && strstr(output, "host_gc_selftest: PASS") != NULL;
    if (!ok) fprintf(stderr, "host gc selftest rc=%d output:\n%s\n", rc, output);
    return ok;
}

static const char *const hgt_script_vars[] = { "TMPDIR", "ZCL_HOST_GC_WORKTREE_GC", "HGT_DELEGATE_GUARD" };
struct hgt_script_env { char *saved[3]; bool present[3]; size_t captured; };

static bool hgt_script_env_save(struct hgt_script_env *saved)
{
    for (size_t i = 0; i < 3; ++i) {
        const char *value = getenv(hgt_script_vars[i]);
        saved->present[i] = value != NULL;
        if (value && !(saved->saved[i] = strdup(value))) return false;
        ++saved->captured;
    }
    return true;
}

static bool hgt_script_env_restore(struct hgt_script_env *saved)
{
    bool ok = true;
    for (size_t i = 0; i < saved->captured; ++i) {
        if (saved->present[i] && saved->saved[i]) {
            if (setenv(hgt_script_vars[i], saved->saved[i], 1)) ok = false;
        } else if (!saved->present[i] && unsetenv(hgt_script_vars[i])) ok = false;
        free(saved->saved[i]);
    }
    return ok;
}

static bool hgt_script_redirected(const struct hgt_script_fixture *f)
{
    struct hgt_script_env saved = {0};
    if (!hgt_script_env_save(&saved)) { (void)hgt_script_env_restore(&saved); return false; }
    const char *values[] = {f->gitdir, f->gitdir, f->repo, f->index, f->objects, f->objects};
    bool ok = setenv("TMPDIR", f->scratch, 1) == 0 &&
        setenv("ZCL_HOST_GC_WORKTREE_GC", f->guard, 1) == 0 &&
        setenv("HGT_DELEGATE_GUARD", f->guard_log, 1) == 0;
    for (size_t i = 0; i < 6; ++i)
        if (setenv(hgt_git_vars[i], values[i], 1)) ok = false;
    if (ok) ok = hgt_script_run();
    for (size_t i = 0; i < 6; ++i) if (unsetenv(hgt_git_vars[i])) ok = false;
    if (!hgt_script_env_restore(&saved)) ok = false;
    if (hgt_exists(f->guard_log)) { fprintf(stderr, "host gc selftest invoked inherited delegate guard\n"); ok = false; }
    return ok;
}

static bool hgt_script_intact(const struct hgt_script_fixture *f)
{
    char after_list[HGT_OUT];
    const char *const list[] = {"worktree", "list", "--porcelain", NULL};
    bool contents_ok = hgt_script_worktree_intact(f);
    bool index_ok = hgt_file_equal(f->index, f->before_index, f->index_size);
    bool listed = hgt_out(f->repo, list, after_list, sizeof after_list) &&
                  !strcmp(f->before_list, after_list);
    bool intact = contents_ok && index_ok && listed;
    if (!intact) fprintf(stderr, "host gc foreign fixture: contents=%d index=%d registry=%d\n",
                         contents_ok, index_ok, listed);
    return intact;
}

static bool hgt_script_isolated(const char *tmp)
{
    struct hgt_script_fixture f = {0};
    if (!hgt_script_prepare(&f, tmp)) return false;
    bool ok = hgt_script_redirected(&f);
    bool intact = hgt_script_intact(&f);
    return ok && intact;
}

struct hgt_spaced_paths {
    char repo[HGT_PATH], script[HGT_PATH], lib[HGT_PATH], evidence[HGT_PATH], pool[HGT_PATH];
};

static bool hgt_spaced_paths(struct hgt_spaced_paths *p, const char *tmp)
{
    return zcl_path_join(p->repo, sizeof p->repo, tmp, "spaces-repo") &&
           zcl_path_join(p->script, sizeof p->script, p->repo, "tools/scripts/worktree_gc.sh") &&
           zcl_path_join(p->lib, sizeof p->lib, p->repo, "tools/scripts/lib") &&
           zcl_path_join(p->evidence, sizeof p->evidence, p->lib, "evidence_sources.sh") &&
           zcl_path_join(p->pool, sizeof p->pool, p->repo, ".claude/worktrees");
}

static bool hgt_spaced_prepare(const struct hgt_spaced_paths *p)
{
    char lane[HGT_PATH];
    const char *lock[] = {"worktree", "lock", lane, NULL};
    return hgt_make_repo(p->repo) && zcl_mkdir_p(p->lib, 0700).ok &&
           zcl_tree_copy("tools/scripts/worktree_gc.sh", p->script, 0, NULL, NULL).ok &&
           zcl_tree_copy("tools/scripts/lib/evidence_sources.sh", p->evidence, 0, NULL, NULL).ok &&
           zcl_mkdir_p(p->pool, 0700).ok &&
           hgt_add_gen(p->repo, p->pool, "locked lane", lane, sizeof lane) && hgt_git(p->repo, lock);
}

static bool hgt_spaced_row(const char *out, const char *verdict, const char *path)
{
    for (const char *line = out; *line;) {
        size_t len = strcspn(line, "\n");
        const char *match = strstr(line, path);
        if (!strncmp(line, verdict, strlen(verdict)) && match && match < line + len)
            return true;
        line += len;
        if (*line) ++line;
    }
    return false;
}

static bool hgt_offline_lanes(const struct hgt_spaced_paths *p)
{
    char locked[HGT_PATH], unlocked[HGT_PATH], parked[HGT_PATH], control[HGT_PATH];
    return zcl_path_join(locked, sizeof locked, p->pool, "locked lane") &&
           hgt_add_gen(p->repo, p->pool, "unlocked lane", unlocked, sizeof unlocked) &&
           zcl_path_join(parked, sizeof parked, p->repo, "parked-locked") &&
           zcl_path_join(control, sizeof control, p->repo, "parked-unlocked") &&
           rename(locked, parked) == 0 && rename(unlocked, control) == 0;
}

/* The lock protects a portable worktree even while its volume is offline. */
static bool hgt_spaced_worktree(const char *tmp)
{
    struct hgt_spaced_paths p;
    char out[HGT_OUT];
    const char *run[] = {"env", "ZCL_GC_MAIN_REF=main", "bash", p.script, "--dry-run", NULL};
    const char *locked = ".claude/worktrees/locked lane ";
    if (!hgt_spaced_paths(&p, tmp) || !hgt_spaced_prepare(&p) ||
        zcl_spawn_capture(run, out, sizeof out, 60000) != 0 ||
        !hgt_spaced_row(out, "LOCKED ", locked))
        return false;
    if (!hgt_offline_lanes(&p) || zcl_spawn_capture(run, out, sizeof out, 60000) != 0)
        return false;
    bool ok = hgt_spaced_row(out, "LOCKED ", locked) &&
              hgt_spaced_row(out, "PRUNABLE ", ".claude/worktrees/unlocked lane ");
    if (!ok) fprintf(stderr, "host gc: incorrect offline worktree registration verdict\n");
    return ok;
}

/* Exercise the actual shell fallback with only private fixture paths. */
static bool hgt_shell_floor_run(const char *root, const char *repo, const char *pool,
                                const char *bin, const char *proc)
{
    char home_env[HGT_PATH + 32], repo_env[HGT_PATH + 32], pool_env[HGT_PATH + 32];
    char proc_env[HGT_PATH + 32], ram_env[HGT_PATH + 32], state_env[HGT_PATH + 32];
    char path_env[HGT_PATH + 64], private_home[HGT_PATH + 16], temp_env[HGT_PATH + 32];
    char out[65536];
    if (snprintf(home_env, sizeof home_env, "ZCL_HOST_GC_HOME=%s", root) >= (int)sizeof home_env ||
        snprintf(repo_env, sizeof repo_env, "ZCL_HOST_GC_REPO=%s", repo) >= (int)sizeof repo_env ||
        snprintf(pool_env, sizeof pool_env, "ZCL_HOST_GC_Z23P=%s", pool) >= (int)sizeof pool_env ||
        snprintf(proc_env, sizeof proc_env, "ZCL_HOST_GC_PROC=%s", proc) >= (int)sizeof proc_env ||
        snprintf(ram_env, sizeof ram_env, "ZCL_HOST_GC_RAM_ROOT=%s/no-ram", root) >= (int)sizeof ram_env ||
        snprintf(state_env, sizeof state_env, "ZCL_HOST_GC_STATE=%s/state", root) >= (int)sizeof state_env ||
        snprintf(private_home, sizeof private_home, "HOME=%s", root) >= (int)sizeof private_home ||
        snprintf(temp_env, sizeof temp_env, "ZCL_HOST_GC_TMP=%s", root) >= (int)sizeof temp_env ||
        snprintf(path_env, sizeof path_env, "PATH=%s:/usr/bin:/bin", bin) >= (int)sizeof path_env) return false;
    const char *argv[] = {"env", "-i", private_home, home_env, repo_env, pool_env, proc_env,
        ram_env, state_env, temp_env, path_env, "LC_ALL=C",
        "ZCL_HOST_GC_Z23_BIN=/nonexistent/z23", "ZCL_HOST_GC_WORKTREE_GC=/nonexistent/worktree-gc",
        "ZCL_HOST_GC_Z23P_MIN_AGE_H=1",
        "tools/scripts/host_gc.sh", "--only", "z23p", "--apply", NULL};
    int rc = zcl_spawn_capture(argv, out, sizeof out, 180000);
    if (rc != 0) fprintf(stderr, "host gc floor fixture rc=%d: %s\n", rc, out);
    return rc == 0 && strstr(out, "LOW DISK") != NULL;
}

struct hgt_floor_fixture {
    char root[HGT_PATH], repo[HGT_PATH], pool[HGT_PATH], bin[HGT_PATH], proc[HGT_PATH];
    char fresh[HGT_PATH], stale[HGT_PATH], df[HGT_PATH];
};

static bool hgt_shell_floor_paths(struct hgt_floor_fixture *f, const char *tmp)
{
    return snprintf(f->root, sizeof f->root, "%s/shell-floor", tmp) < (int)sizeof f->root &&
        snprintf(f->repo, sizeof f->repo, "%s/repo", f->root) < (int)sizeof f->repo &&
        snprintf(f->pool, sizeof f->pool, "%s/.z23p", f->root) < (int)sizeof f->pool &&
        snprintf(f->bin, sizeof f->bin, "%s/bin", f->root) < (int)sizeof f->bin &&
        snprintf(f->proc, sizeof f->proc, "%s/proc", f->root) < (int)sizeof f->proc &&
        snprintf(f->df, sizeof f->df, "%s/df", f->bin) < (int)sizeof f->df;
}

static bool hgt_shell_floor(const char *tmp)
{
    struct hgt_floor_fixture f;
    if (!hgt_shell_floor_paths(&f, tmp)) return false;
    if (mkdir(f.root, 0700) || mkdir(f.pool, 0700) || mkdir(f.bin, 0700) || mkdir(f.proc, 0700) ||
        !hgt_make_repo(f.repo) || !hgt_add_gen(f.repo, f.pool, "fresh", f.fresh, sizeof f.fresh) ||
        !hgt_add_gen(f.repo, f.pool, "stale", f.stale, sizeof f.stale) || !hgt_backdate(f.stale, 48)) return false;
    static const char fake_df[] = "#!/bin/sh\nprintf 'Filesystem 1024-blocks Used Available Capacity Mounted on\\nfixture 2000000000 1999999000 1000 99%% /\\n'\n";
    if (!hgt_write(f.df, fake_df) || chmod(f.df, 0700)) return false;
    return hgt_shell_floor_run(f.root, f.repo, f.pool, f.bin, f.proc) && hgt_exists(f.fresh) && !hgt_exists(f.stale);
}

/* Exercise the real warning paths with private metrics and no mail delivery. */
struct hgt_warning_fixture {
    char root[HGT_PATH], home[HGT_PATH], bin[HGT_PATH], bulk[HGT_PATH];
    char output[HGT_PATH], path[HGT_PATH * 2], z23[HGT_PATH];
};

static bool hgt_warning_program(const char *dir, const char *name, const char *body)
{
    char path[HGT_PATH];
    int n = snprintf(path, sizeof path, "%s/%s", dir, name);
    return n > 0 && (size_t)n < sizeof path && hgt_write(path, body) && chmod(path, 0700) == 0;
}

/* A new rollback pin can reuse an already archived basename. */
static bool hgt_pin_run(const char *root, const char *mode, unsigned count)
{
    char home[HGT_PATH + 8], state[HGT_PATH + 24], path[HGT_PATH + 32];
    snprintf(home, sizeof home, "HOME=%s", root);
    snprintf(state, sizeof state, "ZCL_HOST_GC_STATE=%s/state", root);
    snprintf(path, sizeof path, "PATH=%s/bin:/usr/bin:/bin", root);
    const char *argv[] = {"env", "-i", home, state, path, "LC_ALL=C",
        "ZCL_HOST_GC_PROC=/nonexistent", "ZCL_HOST_GC_Z23_BIN=/nonexistent",
        "ZCL_HOST_GC_LANDED_REPORT=0", "ZCL_HOST_GC_BINBAK_MIN_AGE_D=0",
        "ZCL_HOST_GC_PRESSURE_MIN_FREE_PCT=0", "ZCL_HOST_GC_PRESSURE_CRITICAL_FREE_PCT=0",
        "tools/scripts/host_gc.sh", "--only", "binbak", mode, NULL};
    char out[HGT_OUT], expected[64];
    snprintf(expected, sizeof expected, "binbak: %u pins quarantined,", count);
    int rc = zcl_spawn_capture(argv, out, sizeof out, 30000);
    if (rc == 0 && strstr(out, expected)) return true;
    fprintf(stderr, "host gc rollback pin %s expected %s (rc=%d): %s\n", mode, expected, rc, out);
    return false;
}

static bool hgt_pin_content(const char *path, const char *expected)
{
    FILE *file = fopen(path, "rb");
    if (!file) return false;
    char bytes[32];
    size_t size = fread(bytes, 1, sizeof bytes, file);
    bool ok = feof(file) && !ferror(file) && size == strlen(expected) &&
              memcmp(bytes, expected, size) == 0;
    return fclose(file) == 0 && ok;
}

static bool hgt_pin_quarantine(const char *tmp)
{
    char root[HGT_PATH], bin[HGT_PATH + 8], pin[HGT_PATH + 24];
    char state[HGT_PATH + 8], blocked[HGT_PATH + 24], archived[HGT_PATH + 64];
    if (snprintf(root, sizeof root, "%s/rollback-pins", tmp) >= (int)sizeof root) return false;
    snprintf(bin, sizeof bin, "%s/bin", root);
    snprintf(pin, sizeof pin, "%s/bin/test.bak-pin", root);
    snprintf(state, sizeof state, "%s/state", root);
    snprintf(blocked, sizeof blocked, "%s/quarantine", state);
    snprintf(archived, sizeof archived, "%s/quarantine/2001-02-03/binbak/test.bak-pin", state);
    static const char date[] = "#!/bin/sh\nif [ \"$*\" = '-u +%Y-%m-%d' ]; then echo 2001-02-03; "
        "else exec /bin/date \"$@\"; fi\n";
    static const char df[] = "#!/bin/sh\nprintf 'Filesystem 1024-blocks Used Available Capacity Mounted on\\nfixture 2000000000 1000 1999999000 1%% /\\n'\n";
    if (mkdir(root, 0700) || mkdir(bin, 0700) || mkdir(state, 0700) || !hgt_warning_program(bin, "date", date) ||
        !hgt_warning_program(bin, "df", df) || !hgt_write(pin, "original\n") ||
        !hgt_write(blocked, "")) return false;

    bool ok = hgt_pin_run(root, "--apply", 0);
    ok &= hgt_pin_content(pin, "original\n");
    if (unlink(blocked) != 0) return false;
    ok &= hgt_pin_run(root, "--dry-run", 1);
    ok &= hgt_pin_content(pin, "original\n") && !hgt_exists(archived);
    ok &= hgt_pin_run(root, "--apply", 1);
    ok &= !hgt_exists(pin) && hgt_pin_content(archived, "original\n");
    if (!hgt_write(pin, "replacement\n")) return false;
    ok &= hgt_pin_run(root, "--dry-run", 0);
    ok &= hgt_pin_content(pin, "replacement\n") && hgt_pin_content(archived, "original\n");
    ok &= hgt_pin_run(root, "--apply", 0);
    ok &= hgt_pin_content(pin, "replacement\n") && hgt_pin_content(archived, "original\n");
    return ok;
}

static bool hgt_warning_paths(struct hgt_warning_fixture *f, const char *tmp)
{
    if (snprintf(f->root, sizeof f->root, "%s/warning", tmp) >= (int)sizeof f->root ||
        snprintf(f->home, sizeof f->home, "%s/home", f->root) >= (int)sizeof f->home ||
        snprintf(f->bin, sizeof f->bin, "%s/bin", f->root) >= (int)sizeof f->bin ||
        snprintf(f->bulk, sizeof f->bulk, "%s/bulk", f->home) >= (int)sizeof f->bulk ||
        snprintf(f->output, sizeof f->output, "%s/output", f->root) >= (int)sizeof f->output ||
        snprintf(f->z23, sizeof f->z23, "%s/z23", f->bin) >= (int)sizeof f->z23 ||
        snprintf(f->path, sizeof f->path, "%s:%s", f->bin, getenv("PATH") ? getenv("PATH") : "") >= (int)sizeof f->path)
        return false;
    return true;
}

static bool hgt_warning_setup(struct hgt_warning_fixture *f, const char *tmp)
{
    if (!hgt_warning_paths(f, tmp)) return false;
    if (mkdir(f->root, 0700) || mkdir(f->home, 0700) || mkdir(f->bin, 0700) || mkdir(f->bulk, 0700)) return false;
    static const char df[] = "#!/bin/sh\nprintf 'Filesystem 1024-blocks Used Available Capacity Mounted on\\nfixture 2000000000 1998951424 1048576 99%% /\\n'\n";
    static const char du[] = "#!/bin/bash\nlast=\"${!#}\"\nif [ \"${HGT_PRESSURE_SORT:-0}\" = 1 ]; then exec /usr/bin/du \"$@\"; fi\ncase \"$last\" in */bulk) "
        "awk -v top=\"$last\" -v pad=\"${HGT_PAD:-0}\" 'BEGIN { s=\"\"; for (j=0;j<1950;j++) s=s \"é\"; "
        "for (i=1;i<=50000;i++) printf \"%d\\t%s/%s%s-%05d\\n\", 2000000000-i, top, (pad?\"x\":\"\"), (i<=5?s:\"row\"), i }' ;; "
        "*) exec /usr/bin/du \"$@\" ;; esac\n";
    static const char sort[] = "#!/bin/sh\n[ \"${HGT_FAIL_SORT:-0}\" = 1 ] && exit 37\n"
        "if [ \"${HGT_PRESSURE_SORT:-0}\" = 1 ]; then "
        "{ cat; awk 'BEGIN { for(i=1;i<=50000;i++) printf \"%d\\tpressure-row-%05d\\n\", 2000000000-i, i }'; } | /usr/bin/sort \"$@\"; exit $?; fi\n"
        "exec /usr/bin/sort \"$@\"\n";
    return hgt_warning_program(f->bin, "df", df) && hgt_warning_program(f->bin, "du", du) &&
        hgt_warning_program(f->bin, "sort", sort) && hgt_warning_program(f->bin, "z23", "#!/bin/sh\nexit 0\n") &&
        hgt_warning_program(f->bin, "z23-dev", "#!/bin/sh\nexit 0\n");
}

static void hgt_warning_child(const struct hgt_warning_fixture *f, bool pressure,
                              bool fail_sort, int pad)
{
    int fd = open(f->output, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd < 0 || dup2(fd, STDOUT_FILENO) < 0 || dup2(fd, STDERR_FILENO) < 0) _exit(120);
    close(fd);
    const char *names[] = {"PATH", "LC_ALL", "ZCL_HOST_GC_HOME", "ZCL_HOST_GC_TMP",
        "ZCL_HOST_GC_PROC", "ZCL_HOST_GC_STATE", "ZCL_HOST_GC_REPO", "ZCL_HOST_GC_Z23_BIN",
        "ZCL_HOST_GC_WORKTREE_GC", "HGT_PAD", "HGT_FAIL_SORT", "HGT_PRESSURE_SORT",
        "ZCL_HOST_GC_PRESSURE_MIN_FREE_PCT", "ZCL_HOST_GC_PRESSURE_CRITICAL_FREE_PCT"};
    const char *values[] = {f->path, "C.UTF-8", f->home, f->root, f->root, f->root,
        f->root, f->z23, f->z23, pad ? "1" : "0", fail_sort ? "1" : "0",
        pressure ? "1" : "0", pressure ? "101" : "0", pressure ? "101" : "0"};
    for (size_t i = 0; i < sizeof names / sizeof names[0]; i++)
        if (setenv(names[i], values[i], 1)) _exit(121);
    if (!setlocale(LC_CTYPE, "")) {
        if (setenv("LC_ALL", "en_US.UTF-8", 1) || !setlocale(LC_CTYPE, "")) _exit(123);
    }
    execl("tools/scripts/host_gc.sh", "host_gc.sh", "--only", pressure ? "worktree" : "lowdisk", "--dry-run", (char *)NULL);
    _exit(122);
}

static int hgt_warning_run(const struct hgt_warning_fixture *f, bool pressure,
                           bool fail_sort, int pad, char *out, size_t size)
{
    if (!out || size < 2) return -1;
    out[0] = 0;
    pid_t child = fork();
    if (child < 0) return -1;
    if (child == 0) hgt_warning_child(f, pressure, fail_sort, pad);
    int status;
    if (waitpid(child, &status, 0) != child || !WIFEXITED(status)) return -1;
    FILE *file = fopen(f->output, "rb");
    if (!file) return -1;
    size_t n = fread(out, 1, size - 1, file);
    bool ok = !ferror(file) && feof(file);
    if (fclose(file) != 0) ok = false;
    out[n] = '\0';
    return ok ? WEXITSTATUS(status) : -1;
}

static bool hgt_warning_utf8(const char *s, size_t n)
{
    for (size_t i = 0; i < n; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c < 0x80) continue;
        if (c != 0xc3 || ++i >= n || (unsigned char)s[i] != 0xa9) return false;
    }
    return true;
}

static bool hgt_warning_test(const char *tmp)
{
    struct hgt_warning_fixture f = {0};
    char out[65536];
    if (!hgt_warning_setup(&f, tmp)) return false;
    bool bounded = false;
    for (int pad = 0; pad < 2 && !bounded; pad++) {
        if (hgt_warning_run(&f, false, false, pad, out, sizeof out) != 0) { fprintf(stderr, "warning run failed: %.300s\n", out); return false; }
        char *body = strstr(out, "would post: ");
        if (!body) { fprintf(stderr, "warning missing body: %.300s\n", out); return false; }
        body += strlen("would post: ");
        char *end = strchr(body, '\n');
        if (!end || (size_t)(end - body) != 4000) { fprintf(stderr, "warning length=%zu\n", end ? (size_t)(end-body) : 0); return false; }
        bounded = strstr(body, "é") && hgt_warning_utf8(body, 4000);
    }
    if (!bounded) { fprintf(stderr, "warning utf8 boundary failed\n"); return false; }
    int sort_rc = hgt_warning_run(&f, false, true, 0, out, sizeof out);
    if (sort_rc != 37) { fprintf(stderr, "warning sort failure rc=%d\n", sort_rc); return false; }
    if (hgt_warning_run(&f, true, false, 0, out, sizeof out) != 0) { fprintf(stderr, "pressure run failed: %.300s\n", out); return false; }
    const char *p = out;
    for (int i = 1; i <= 10; i++) {
        char expected[32];
        snprintf(expected, sizeof expected, "pressure-row-%05d", i);
        p = strstr(p, expected);
        if (!p) { fprintf(stderr, "pressure row missing: %s\n", expected); return false; }
        p += strlen(expected);
    }
    return strstr(p, "pressure-row-00011") == NULL;
}

static void hgt_chomp(char *s)
{
    size_t n = strlen(s);
    while (n > 0 && (s[n - 1] == '\n' || s[n - 1] == '\r'))
        s[--n] = '\0';
}

static int hgt_count_refs(const char *repo, const char *prefix)
{
    const char *args[] = { "for-each-ref", "--format=%(refname)", prefix,
                           NULL };
    char out[HGT_OUT];
    int n = 0;
    if (!hgt_out(repo, args, out, sizeof(out)))
        return -1;
    for (const char *p = out; *p; p++)
        n += *p == '\n';
    return n;
}

struct hgt_arch {
    char root[HGT_PATH], repo[HGT_PATH], pool[HGT_PATH], units[HGT_PATH];
    char reach[HGT_PATH], uniq[HGT_PATH], dmod[HGT_PATH], duntr[HGT_PATH];
    char dnest[HGT_PATH], unit[HGT_PATH], fail[HGT_PATH];
};

/* Back-date a worktree directory and the index and HEAD of its gitdir. */
static bool hgt_age(const struct hgt_arch *a, const char *name,
                    const char *wt)
{
    static const char *const files[] = { "index", "HEAD" };
    char path[HGT_PATH + 64];
    if (!hgt_backdate(wt, HGT_OLD_HOURS))
        return false;
    for (size_t i = 0; i < 2; i++) {
        (void)snprintf(path, sizeof(path), "%s/.git/worktrees/%s/%s", a->repo,
                       name, files[i]);
        if (!hgt_backdate(path, HGT_OLD_HOURS))
            return false;
    }
    return true;
}

/* A clean generation whose HEAD is one commit no other ref holds. */
static bool hgt_unique_gen(const struct hgt_arch *a, const char *name,
                           char *path, size_t cap)
{
    const char *commit[] = {
        "-c", "user.name=z23-test", "-c", "user.email=z23@example.invalid",
        "-c", "commit.gpgsign=false", "commit", "-q", "--allow-empty",
        "-m", name, NULL };
    return hgt_add_gen(a->repo, a->pool, name, path, cap) &&
           hgt_git(path, commit) && hgt_age(a, name, path);
}

static bool hgt_arch_dirty(const struct hgt_arch *a)
{
    char file[HGT_PATH + 32], inner[HGT_PATH + 32];
    static const char *const init[] = { "init", "-q", NULL };
    (void)snprintf(file, sizeof(file), "%s/seed.txt", a->dmod);
    if (!hgt_write(file, "changed\n"))
        return false;
    (void)snprintf(file, sizeof(file), "%s/new.txt", a->duntr);
    if (!hgt_write(file, "untracked\n"))
        return false;
    (void)snprintf(inner, sizeof(inner), "%s/inner", a->dnest);
    return mkdir(inner, 0700) == 0 && hgt_git(inner, init);
}

static bool hgt_arch_gens(struct hgt_arch *a)
{
    return hgt_add_gen(a->repo, a->pool, "reach", a->reach, HGT_PATH) &&
           hgt_add_gen(a->repo, a->pool, "dmod", a->dmod, HGT_PATH) &&
           hgt_add_gen(a->repo, a->pool, "duntr", a->duntr, HGT_PATH) &&
           hgt_add_gen(a->repo, a->pool, "dnest", a->dnest, HGT_PATH) &&
           hgt_add_gen(a->repo, a->pool, "unit", a->unit, HGT_PATH) &&
           hgt_unique_gen(a, "uniq", a->uniq, HGT_PATH);
}

static bool hgt_arch_build(struct hgt_arch *a, const char *tmp)
{
    char unit[HGT_PATH + 32];
    (void)snprintf(a->root, sizeof(a->root), "%s/archive", tmp);
    (void)snprintf(a->repo, sizeof(a->repo), "%s/repo", a->root);
    (void)snprintf(a->pool, sizeof(a->pool), "%s/pool", a->root);
    (void)snprintf(a->units, sizeof(a->units), "%s/units", a->root);
    (void)snprintf(unit, sizeof(unit), "%s/job.service", a->units);
    if (mkdir(a->root, 0700) != 0 || mkdir(a->pool, 0700) != 0 ||
        mkdir(a->units, 0700) != 0 || !hgt_make_repo(a->repo) ||
        !hgt_write(unit, "WorkingDirectory=%h/pool/unit\n"))
        return false;
    return hgt_arch_gens(a) && hgt_arch_dirty(a) &&
           hgt_age(a, "reach", a->reach) &&
           hgt_age(a, "dmod", a->dmod) && hgt_age(a, "duntr", a->duntr) &&
           hgt_age(a, "dnest", a->dnest) && hgt_age(a, "unit", a->unit);
}

static void hgt_arch_request(const struct hgt_arch *a,
                             struct host_gc_request *req, bool apply)
{
    hgt_seed_request(req, a->pool);
    (void)snprintf(req->home, sizeof(req->home), "%s", a->root);
    (void)snprintf(req->unit_dir, sizeof(req->unit_dir), "%s", a->units);
    req->age_days = HOST_GC_DEFAULT_AGE_DAYS;
    req->apply = apply;
}

static bool hgt_arch_dirty_kept(const struct hgt_arch *a)
{
    return hgt_exists(a->dmod) && hgt_exists(a->duntr) &&
           hgt_exists(a->dnest) && hgt_exists(a->unit);
}

static bool hgt_listed(const struct host_gc_report *r, const char *path,
                       int min_count)
{
    for (size_t i = 0; i < r->nreviews; i++)
        if (!strcmp(r->reviews[i].path, path))
            return r->reviews[i].dirty_count >= min_count;
    return false;
}

struct hgt_route_fixture {
    char root[HGT_PATH], repo[HGT_PATH], foreign[HGT_PATH], pool[HGT_PATH];
    char candidate[HGT_PATH], sentinel[HGT_PATH], index[HGT_PATH];
    char gitdir[HGT_PATH], objects[HGT_PATH];
    char foreign_head[HGT_OUT];
};

static bool hgt_route_setup(struct hgt_route_fixture *f)
{
    if (!test_mkdtemp(f->root, sizeof f->root, "host_gc_routes")) return false;
    snprintf(f->repo, sizeof f->repo, "%s/repo", f->root);
    snprintf(f->foreign, sizeof f->foreign, "%s/foreign", f->root);
    snprintf(f->pool, sizeof f->pool, "%s/pool", f->root);
    snprintf(f->index, sizeof f->index, "%s/.git/index", f->foreign);
    snprintf(f->gitdir, sizeof f->gitdir, "%s/.git", f->foreign);
    snprintf(f->objects, sizeof f->objects, "%s/.git/objects", f->foreign);
    if (!hgt_make_repo(f->repo) || !hgt_make_repo(f->foreign) ||
        mkdir(f->pool, 0700) != 0 ||
        !hgt_add_gen(f->repo, f->pool, "dirty", f->candidate, sizeof f->candidate) ||
        !hgt_backdate(f->candidate, 48)) return false;
    snprintf(f->sentinel, sizeof f->sentinel, "%s/seed.txt", f->candidate);
    const char *head[] = { "rev-parse", "HEAD", NULL };
    return hgt_write(f->sentinel, "dirty sentinel\n") &&
           hgt_out(f->foreign, head, f->foreign_head, sizeof f->foreign_head);
}

static bool hgt_route_set(const struct hgt_route_fixture *f, bool all)
{
    if (setenv("GIT_WORK_TREE", f->foreign, 1) || setenv("GIT_INDEX_FILE", f->index, 1)) return false;
    if (!all) return true;
    return !setenv("GIT_DIR", f->gitdir, 1) && !setenv("GIT_COMMON_DIR", f->gitdir, 1) &&
           !setenv("GIT_OBJECT_DIRECTORY", f->objects, 1) &&
           !setenv("GIT_ALTERNATE_OBJECT_DIRECTORIES", f->objects, 1);
}

static bool hgt_route_env_unchanged(const struct hgt_route_fixture *f, bool all)
{
    const char *work = getenv("GIT_WORK_TREE"), *index = getenv("GIT_INDEX_FILE");
    if (!work || strcmp(work, f->foreign) || !index || strcmp(index, f->index)) return false;
    if (!all) return true;
    const char *dir = getenv("GIT_DIR"), *common = getenv("GIT_COMMON_DIR");
    const char *objects = getenv("GIT_OBJECT_DIRECTORY"), *alternate = getenv("GIT_ALTERNATE_OBJECT_DIRECTORIES");
    return dir && !strcmp(dir, f->gitdir) && common && !strcmp(common, f->gitdir) &&
           objects && !strcmp(objects, f->objects) && alternate && !strcmp(alternate, f->objects);
}

static bool hgt_route_run(const struct hgt_route_fixture *f, bool all, bool apply,
                          struct host_gc_report *report)
{
    struct hgt_env saved;
    if (!hgt_env_clear(&saved)) { (void)hgt_env_restore(&saved); return false; }
    struct host_gc_request req;
    hgt_seed_request(&req, f->pool);
    req.apply = apply;
    bool ok = hgt_route_set(f, all) && host_gc_run(&req, report) && hgt_route_env_unchanged(f, all);
    return hgt_env_restore(&saved) && ok;
}

static int hgt_route_tests(void)
{
    int failures = 0;
    struct hgt_route_fixture f = {0};
    struct host_gc_report report;
    const struct host_gc_class *cls;
    TEST("host gc: inherited Git selectors cannot redirect repository or dirty status") {
        ASSERT(hgt_route_setup(&f));
        ASSERT(hgt_route_run(&f, false, false, &report));
        cls = hgt_class(&report, "z23p");
        ASSERT(cls && cls->need_review == 1 && hgt_listed(&report, f.candidate, 1));
        ASSERT(hgt_route_run(&f, false, true, &report));
        cls = hgt_class(&report, "z23p");
        ASSERT(cls && cls->need_review == 1 && hgt_listed(&report, f.candidate, 1));
        ASSERT(hgt_exists(f.sentinel));
        char bytes[32] = {0};
        FILE *in = fopen(f.sentinel, "r");
        ASSERT(in != NULL);
        bool read_ok = fgets(bytes, sizeof bytes, in) != NULL;
        ASSERT(fclose(in) == 0 && read_ok);
        ASSERT_STR_EQ(bytes, "dirty sentinel\n");
        ASSERT(hgt_route_run(&f, true, false, &report));
        cls = hgt_class(&report, "z23p");
        ASSERT(cls && !strcmp(cls->repo, f.repo) && cls->registered == 1 && cls->need_review == 1);
        char foreign_seed[HGT_PATH];
        snprintf(foreign_seed, sizeof foreign_seed, "%s/seed.txt", f.foreign);
        in = fopen(foreign_seed, "r");
        ASSERT(in != NULL);
        read_ok = fgets(bytes, sizeof bytes, in) != NULL;
        ASSERT(fclose(in) == 0 && read_ok);
        ASSERT_STR_EQ(bytes, "fixture\n");
        char foreign_head[HGT_OUT], status[HGT_OUT];
        const char *head[] = { "rev-parse", "HEAD", NULL };
        const char *status_args[] = { "--no-optional-locks", "status", "--porcelain", "--untracked-files=all", NULL };
        ASSERT(hgt_out(f.foreign, head, foreign_head, sizeof foreign_head));
        ASSERT_STR_EQ(foreign_head, f.foreign_head);
        ASSERT(hgt_out(f.foreign, status_args, status, sizeof status));
        ASSERT_STR_EQ(status, "");
        PASS();
    } _test_next:;
    if (f.root[0]) (void)test_rm_rf_recursive(f.root);
    return failures;
}

static int hgt_arch_dry(const struct hgt_arch *a)
{
    struct host_gc_request req;
    struct host_gc_report report;
    const struct host_gc_class *cls;
    int failures = 0;

    TEST("host gc clean-only: a dry run lists dirty work and removes nothing") {
        hgt_arch_request(a, &req, false);
        ASSERT(host_gc_run(&req, &report));
        cls = hgt_class(&report, "z23p");
        ASSERT(cls != NULL);
        ASSERT_EQ(cls->registered, 6);
        ASSERT_EQ(cls->reapable, 2);
        ASSERT_EQ(cls->unique_archived, 1);
        ASSERT_EQ(cls->need_review, 3);
        ASSERT_EQ(cls->in_use, 1);
        ASSERT_EQ(report.nreviews, (size_t)3);
        ASSERT(hgt_listed(&report, a->dmod, 1));
        ASSERT(hgt_listed(&report, a->duntr, 1));
        ASSERT(hgt_listed(&report, a->dnest, 1));
        ASSERT(hgt_exists(a->reach) && hgt_exists(a->uniq));
        ASSERT_EQ(hgt_count_refs(a->repo, "refs/archive"), 0);
        PASS();
    }

    TEST("host gc clean-only: age_days 0 keeps a unique HEAD") {
        hgt_arch_request(a, &req, false);
        req.age_days = 0;
        ASSERT(host_gc_run(&req, &report));
        cls = hgt_class(&report, "z23p");
        ASSERT(cls != NULL);
        ASSERT_EQ(cls->reapable, 1);
        ASSERT_EQ(cls->unique_archived, 0);
        ASSERT_EQ(cls->need_review, 4);
        PASS();
    }
_test_next:;
    return failures;
}

static int hgt_arch_apply(const struct hgt_arch *a)
{
    struct host_gc_request req;
    struct host_gc_report report;
    const struct host_gc_class *cls;
    char want[HGT_OUT], got[HGT_OUT];
    const char *head[] = { "rev-parse", "HEAD", NULL };
    const char *list[] = { "for-each-ref", "--format=%(objectname)",
                           "refs/archive/wt", NULL };
    int failures = 0;

    TEST("host gc clean-only: apply removes clean trees, pins the unique HEAD, keeps dirty ones") {
        ASSERT(hgt_out(a->uniq, head, want, sizeof(want)));
        hgt_chomp(want);
        hgt_arch_request(a, &req, true);
        ASSERT(host_gc_run(&req, &report));
        cls = hgt_class(&report, "z23p");
        ASSERT(cls != NULL);
        ASSERT_EQ(cls->unique_archived, 1);
        ASSERT_EQ(cls->kept_on_failure, 0);
        ASSERT(!hgt_exists(a->reach) && !hgt_exists(a->uniq));
        ASSERT(hgt_arch_dirty_kept(a));
        ASSERT_EQ(hgt_count_refs(a->repo, "refs/archive/wt"), 1);
        ASSERT(hgt_out(a->repo, list, got, sizeof(got)));
        hgt_chomp(got);
        ASSERT_STR_EQ(got, want);
        PASS();
    }
_test_next:;
    return failures;
}

/* The pin cannot be written: the unique worktree must stand. */
static int hgt_arch_pin_failure(struct hgt_arch *a)
{
    struct host_gc_request req;
    struct host_gc_report report;
    const struct host_gc_class *cls;
    char dir[HGT_PATH + 32];
    int failures = 0;

    TEST("host gc clean-only: a failed pin keeps the unique worktree") {
        (void)snprintf(dir, sizeof(dir), "%s/.git/refs/archive/wt", a->repo);
        ASSERT(hgt_unique_gen(a, "fail", a->fail, HGT_PATH));
        ASSERT(chmod(dir, 0500) == 0);
        hgt_arch_request(a, &req, true);
        ASSERT(host_gc_run(&req, &report));
        (void)chmod(dir, 0700);
        cls = hgt_class(&report, "z23p");
        ASSERT(cls != NULL);
        ASSERT_EQ(cls->kept_on_failure, 1);
        ASSERT_EQ(cls->unique_archived, 0);
        ASSERT(hgt_exists(a->fail));
        ASSERT_EQ(hgt_count_refs(a->repo, "refs/archive/wt"), 1);
        PASS();
    }
_test_next:;
    return failures;
}

static int hgt_archive_tests(const char *tmp)
{
    struct hgt_arch a;
    int failures = 0;

    TEST("host gc clean-only: the fixture repository and its generations build") {
        memset(&a, 0, sizeof(a));
        ASSERT(hgt_arch_build(&a, tmp));
        PASS();
    }

    failures += hgt_arch_dry(&a);
    failures += hgt_arch_apply(&a);
    failures += hgt_arch_pin_failure(&a);
_test_next:;
    return failures;
}

/* ------------------------------------------------ disposable gate-copy pools */

/* A child process holding an exclusive flock on `lockfile`, like r2gate while
 * a gate runs. Parked until killed by its exact pid. */
static pid_t hgt_hold_flock(const char *lockfile)
{
    int ready[2];
    if (pipe(ready) != 0) return -1;
    pid_t pid = fork();
    if (pid == 0) {
        close(ready[0]);
        int fd = open(lockfile, O_RDWR | O_CREAT, 0600);
        if (fd < 0 || flock(fd, LOCK_EX | LOCK_NB) != 0) _exit(2);
        if (write(ready[1], "R", 1) != 1) _exit(3);
        close(ready[1]);
        for (;;) pause();
    }
    close(ready[1]);
    bool ok = hgt_child_ready(ready[0]);
    if (pid > 0 && ok) return pid;
    if (pid > 0) { kill(pid, SIGKILL); waitpid(pid, NULL, 0); }
    return -1;
}

struct hgt_disp {
    struct hgt_arch a;
    char plain_pool[HGT_PATH];
    char reap[HGT_PATH], held[HGT_PATH], young[HGT_PATH], sym[HGT_PATH];
    char orph[HGT_PATH], plain[HGT_PATH], target[HGT_PATH];
    pid_t holder;
};

static bool hgt_sibling(const char *wt, const char *suffix, const char *text)
{
    char path[HGT_PATH + 32];
    (void)snprintf(path, sizeof(path), "%s%s", wt, suffix);
    return hgt_write(path, text);
}

static bool hgt_sibling_exists(const char *wt, const char *suffix)
{
    char path[HGT_PATH + 32];
    struct stat st;
    (void)snprintf(path, sizeof(path), "%s%s", wt, suffix);
    return lstat(path, &st) == 0;
}

/* A unique-HEAD generation made dirty with an untracked file after its
 * commit, optionally aged past every floor, with the three r2gate siblings. */
static bool hgt_disp_gen(const struct hgt_arch *a, const char *name, char *wt,
                         bool old)
{
    char file[HGT_PATH + 32];
    if (!hgt_unique_gen(a, name, wt, HGT_PATH))
        return false;
    (void)snprintf(file, sizeof(file), "%s/dirty.txt", wt);
    if (!hgt_write(file, "dirty\n") || (old && !hgt_age(a, name, wt)))
        return false;
    return hgt_sibling(wt, ".bundle", "bundle\n") &&
           hgt_sibling(wt, ".prime.log", "log\n") &&
           hgt_sibling(wt, ".lock", "");
}

/* A gate copy git no longer registers: a .git file naming a worktree
 * administrative directory that is gone, and a sibling .lock. */
static bool hgt_disp_orphan(struct hgt_disp *d)
{
    char dotgit[HGT_PATH + 32], body[HGT_PATH + 64];
    (void)snprintf(d->orph, sizeof(d->orph), "%s/orph", d->a.pool);
    (void)snprintf(dotgit, sizeof(dotgit), "%s/.git", d->orph);
    (void)snprintf(body, sizeof(body), "gitdir: %s/.git/worktrees/gone\n",
                   d->a.repo);
    return mkdir(d->orph, 0700) == 0 && hgt_write(dotgit, body) &&
           hgt_sibling(d->orph, ".lock", "") &&
           hgt_backdate(d->orph, HGT_OLD_HOURS);
}

static bool hgt_disp_symlinked(struct hgt_disp *d)
{
    char link[HGT_PATH + 32];
    (void)snprintf(link, sizeof(link), "%s.bundle", d->sym);
    return unlink(link) == 0 && symlink(d->target, link) == 0;
}

static bool hgt_disp_build(struct hgt_disp *d, const char *tmp)
{
    char lockfile[HGT_PATH + 32];
    struct hgt_arch *a = &d->a;
    struct hgt_arch pl;
    (void)snprintf(a->root, sizeof(a->root), "%s/disp", tmp);
    (void)snprintf(a->repo, sizeof(a->repo), "%s/repo", a->root);
    (void)snprintf(a->pool, sizeof(a->pool), "%s/pool", a->root);
    (void)snprintf(d->plain_pool, sizeof(d->plain_pool), "%s/plain", a->root);
    (void)snprintf(d->target, sizeof(d->target), "%s/target.bundle", a->root);
    if (mkdir(a->root, 0700) != 0 || mkdir(a->pool, 0700) != 0 ||
        mkdir(d->plain_pool, 0700) != 0 || !hgt_make_repo(a->repo) ||
        !hgt_write(d->target, "precious\n"))
        return false;
    if (!hgt_disp_gen(a, "reap", d->reap, true) ||
        !hgt_disp_gen(a, "held", d->held, true) ||
        !hgt_disp_gen(a, "sym", d->sym, true) || !hgt_disp_symlinked(d))
        return false;
    if (!hgt_add_gen(a->repo, a->pool, "young", d->young, HGT_PATH) ||
        !hgt_sibling(d->young, "/dirty.txt", "dirty\n") ||
        !hgt_sibling(d->young, ".lock", ""))
        return false;
    pl = *a;
    (void)snprintf(pl.pool, sizeof(pl.pool), "%s", d->plain_pool);
    if (!hgt_disp_gen(&pl, "plain", d->plain, true))
        return false;
    (void)snprintf(lockfile, sizeof(lockfile), "%s.lock", d->held);
    d->holder = hgt_hold_flock(lockfile);
    return d->holder > 0 && hgt_disp_orphan(d);
}

static void hgt_disp_request(const struct hgt_disp *d,
                             struct host_gc_request *req, bool apply)
{
    hgt_seed_request(req, d->a.pool);
    (void)snprintf(req->home, sizeof(req->home), "%s", d->a.root);
    (void)snprintf(req->pools[0].name, sizeof(req->pools[0].name), "gate");
    req->pools[0].disposable = true;
    (void)snprintf(req->pools[1].name, sizeof(req->pools[1].name), "plain");
    (void)snprintf(req->pools[1].path, sizeof(req->pools[1].path), "%s",
                   d->plain_pool);
    req->npools = 2;
    req->floor_hours = 24;
    req->age_days = 1;
    req->apply = apply;
}

/* A fixture inventory entry for a process that cannot be read whole (no fd
 * directory, no cwd) with a status file naming its uid. */
static bool hgt_fake_proc(const char *proc_root, const char *pid,
                          unsigned uid)
{
    char dir[HGT_PATH + 16], file[HGT_PATH + 32], body[96];
    (void)snprintf(dir, sizeof(dir), "%s/%s", proc_root, pid);
    (void)snprintf(file, sizeof(file), "%s/status", dir);
    (void)snprintf(body, sizeof(body), "Name:\tx\nUid:\t%u\t%u\t%u\t%u\n", uid,
                   uid, uid, uid);
    return (mkdir(dir, 0700) == 0 || errno == EEXIST) && hgt_write(file, body);
}

static int hgt_disp_dry(struct hgt_disp *d)
{
    struct host_gc_request req;
    struct host_gc_report report;
    const struct host_gc_class *cls, *plain;
    int failures = 0;

    TEST("host gc disposable: a dry run classifies idle dirty copies and removes nothing") {
        hgt_disp_request(d, &req, false);
        ASSERT(host_gc_run(&req, &report));
        cls = hgt_class(&report, "gate");
        plain = hgt_class(&report, "plain");
        ASSERT(cls != NULL && plain != NULL);
        ASSERT(cls->disposable && !plain->disposable);
        ASSERT_EQ(cls->registered, 5);
        ASSERT_EQ(cls->orphaned, 1);
        ASSERT_EQ(cls->reapable, 3);
        ASSERT_EQ(cls->unique_archived, 2);
        ASSERT_EQ(cls->locked, 1);
        ASSERT_EQ(cls->too_young, 1);
        ASSERT_EQ(cls->need_review, 0);
        ASSERT_EQ(plain->need_review, 1);
        ASSERT_EQ(plain->reapable, 0);
        ASSERT(hgt_listed(&report, d->plain, 1));
        ASSERT(hgt_exists(d->reap) && hgt_exists(d->held) &&
               hgt_exists(d->young) && hgt_exists(d->sym) &&
               hgt_exists(d->orph) && hgt_exists(d->plain));
        ASSERT(hgt_sibling_exists(d->reap, ".bundle"));
        ASSERT_EQ(hgt_count_refs(d->a.repo, "refs/archive"), 0);
        PASS();
    }
_test_next:;
    return failures;
}

static bool hgt_bad_uid_inventory(struct host_gc_request *req, const char *reap)
{
    static const char *const bad[] = {
        "+4242", "-4242", "4242junk", "4294967296",
        "18446744073709551616", "-18446744073709551615"
    };
    char path[HGT_PATH + 32], body[256];
    struct host_gc_report report;
    (void)snprintf(path, sizeof(path), "%s/2/status", req->proc_root);
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        (void)snprintf(body, sizeof(body), "Uid:\t%s\t%s\t%s\t%s\n",
                       bad[i], bad[i], bad[i], bad[i]);
        if (!hgt_write(path, body) || !host_gc_run(req, &report)) return false;
        const char *reason = hgt_refusal(&report, reap);
        if (!reason || strcmp(reason, "process_inventory_incomplete") != 0)
            return false;
    }
    return true;
}

static int hgt_disp_inventory(struct hgt_disp *d)
{
    struct host_gc_request req;
    struct host_gc_report report;
    const struct host_gc_class *cls;
    const char *reason;
    char status[HGT_PATH + 32], dir[HGT_PATH + 16];
    int failures = 0;

    TEST("host gc disposable: an unreadable process of another non-root uid is ignored, ours or root's is not") {
        hgt_disp_request(d, &req, false);
        ASSERT(hgt_fake_proc(req.proc_root, "2", (unsigned)geteuid() + 4242u));
        ASSERT(host_gc_run(&req, &report));
        cls = hgt_class(&report, "gate");
        ASSERT(cls != NULL && cls->reapable == 3);
        ASSERT(hgt_refusal(&report, d->reap) == NULL);
        ASSERT(hgt_bad_uid_inventory(&req, d->reap));
        ASSERT(hgt_fake_proc(req.proc_root, "2", (unsigned)geteuid()));
        ASSERT(host_gc_run(&req, &report));
        reason = hgt_refusal(&report, d->reap);
        ASSERT(reason != NULL && strcmp(reason, "process_inventory_incomplete") == 0);
        ASSERT(hgt_fake_proc(req.proc_root, "2", 0));
        ASSERT(host_gc_run(&req, &report));
        reason = hgt_refusal(&report, d->reap);
        ASSERT(reason != NULL && strcmp(reason, "process_inventory_incomplete") == 0);
        (void)snprintf(status, sizeof(status), "%s/2/status", req.proc_root);
        (void)snprintf(dir, sizeof(dir), "%s/2", req.proc_root);
        ASSERT(unlink(status) == 0 && rmdir(dir) == 0);
        PASS();
    }
_test_next:;
    return failures;
}

static int hgt_disp_apply(struct hgt_disp *d)
{
    struct host_gc_request req;
    struct host_gc_report report;
    const struct host_gc_class *cls;
    int failures = 0;

    TEST("host gc disposable: apply reaps idle dirty copies with their siblings, pinning first") {
        hgt_disp_request(d, &req, true);
        ASSERT(host_gc_run(&req, &report));
        cls = hgt_class(&report, "gate");
        ASSERT(cls != NULL);
        ASSERT_EQ(cls->kept_on_failure, 0);
        ASSERT(cls->bytes_reclaimed > 0);
        ASSERT(!hgt_exists(d->reap) && !hgt_exists(d->orph) && !hgt_exists(d->sym));
        ASSERT(!hgt_sibling_exists(d->reap, ".bundle"));
        ASSERT(!hgt_sibling_exists(d->reap, ".prime.log"));
        ASSERT(!hgt_sibling_exists(d->reap, ".lock"));
        ASSERT(!hgt_sibling_exists(d->orph, ".lock"));
        ASSERT_EQ(hgt_count_refs(d->a.repo, "refs/archive/wt"), 2);
        /* a symlinked sibling is not followed, and not unlinked either */
        ASSERT(hgt_exists(d->target));
        ASSERT(hgt_sibling_exists(d->sym, ".bundle"));
        /* flock-held and too-young copies, and the non-disposable one, stand */
        ASSERT(hgt_exists(d->held) && hgt_sibling_exists(d->held, ".lock"));
        ASSERT(hgt_sibling_exists(d->held, ".bundle"));
        ASSERT(hgt_exists(d->young) && hgt_exists(d->plain));
        PASS();
    }
_test_next:;
    return failures;
}

static int hgt_disp_relative(struct hgt_disp *d)
{
    char wt[HGT_PATH], precious[HGT_PATH + 32];
    const char *lock[] = {"worktree", "lock", wt, NULL};
    const char *head[] = {"rev-parse", "--verify", "HEAD", NULL};
    struct host_gc_request req;
    struct host_gc_report report;
    const struct host_gc_class *cls;
    int failures = 0;
    TEST("host gc disposable: a relative gitfile resolves to the locked registration in dry run and apply") {
        ASSERT(hgt_add_gen(d->a.repo, d->a.pool, "relative", wt, sizeof(wt)));
        ASSERT(hgt_git(d->a.repo, lock));
        ASSERT(hgt_sibling(wt, "/.git", "gitdir: ../../repo/.git/worktrees/relative\n"));
        ASSERT(hgt_git(wt, head));
        ASSERT(hgt_sibling(wt, ".lock", ""));
        (void)snprintf(precious, sizeof(precious), "%s/local-work", wt);
        ASSERT(hgt_write(precious, "uncommitted work\n") && hgt_backdate(wt, HGT_OLD_HOURS));
        hgt_disp_request(d, &req, false);
        ASSERT(host_gc_run(&req, &report));
        cls = hgt_class(&report, "gate");
        ASSERT(cls != NULL && cls->orphaned == 0);
        req.apply = true;
        ASSERT(host_gc_run(&req, &report));
        ASSERT(hgt_exists(precious) && hgt_sibling_exists(wt, ".lock") && hgt_git(wt, head));
        PASS();
    }
_test_next:;
    return failures;
}

static int hgt_disposable_tests(const char *tmp)
{
    struct hgt_disp d;
    int failures = 0;

    memset(&d, 0, sizeof(d));
    d.holder = -1;
    TEST("host gc disposable: the gate-copy fixture builds") {
        ASSERT(hgt_disp_build(&d, tmp));
        PASS();
    }
    failures += hgt_disp_dry(&d);
    failures += hgt_disp_inventory(&d);
    failures += hgt_disp_apply(&d);
    failures += hgt_disp_relative(&d);
_test_next:;
    if (d.holder > 0) {
        (void)kill(d.holder, SIGKILL);
        (void)waitpid(d.holder, NULL, 0);
    }
    return failures;
}

#if defined(__linux__)
static bool hgt_epoch_dir(const char *repo, char digit, bool candidate)
{
    char name[65], path[2048], file[2100], content[1024];
    memset(name, digit, 64); name[64] = 0;
    (void)snprintf(path, sizeof(path), "%s/build/%s/epochs/%s", repo,
        candidate ? "bin/dev" : "dev-obj", name);
    if (!zcl_mkdir_p(path, 0700).ok) return false;
    if (candidate) {
        (void)snprintf(file, sizeof(file), "%s/program", path);
        return hgt_write(file, "candidate\n");
    }
    (void)snprintf(file, sizeof(file), "%s/.leases", path);
    if (mkdir(file, 0700) != 0) return false;
    (void)snprintf(file, sizeof(file), "%s/.build-session", path);
    (void)snprintf(content, sizeof(content),
        "schema=zcl.build_epoch_session.v1\nsource_id=%s\ncomplete=1\nmutation=%s\n"
        "compiler_id=%s\nepoch=%s\nprofile=dev-v2\nflags_sha256=%s\n",
        name, name, name, name, name);
    return hgt_write(file, content);
}
static bool hgt_epoch_producer(const char *repo, bool compatible)
{
    char dir[2048], path[2100];
    (void)snprintf(dir, sizeof(dir), "%s/tools/dev", repo);
    if (!zcl_mkdir_p(dir, 0700).ok) return false;
    (void)snprintf(path, sizeof(path), "%s/build-epoch-session.sh", dir);
    return hgt_write(path, compatible ?
        "#!/bin/sh\n# z23-epoch-gc-protocol: lock-before-generation, preserve-staged-v1\n" : "#!/bin/sh\n");
}
static bool hgt_epoch_setup(const char *repo)
{
    char path[2048], name[66]; memset(name, '5', 64); name[64] = '\n'; name[65] = 0;
    if (!hgt_make_repo(repo) || !hgt_epoch_producer(repo, true)) return false;
    for (char d = '1'; d <= '5'; ++d)
        if (!hgt_epoch_dir(repo, d, false) || !hgt_epoch_dir(repo, d, true)) return false;
    (void)snprintf(path, sizeof(path), "%s/build/dev-obj/.current-epoch", repo);
    if (!hgt_write(path, name)) return false;
    (void)snprintf(path, sizeof(path), "%s/build/bin/dev/.current-epoch", repo);
    if (!hgt_write(path, name)) return false;
    (void)snprintf(path, sizeof(path), "%s/build/dev-obj/.epoch-gc.lock", repo);
    if (!hgt_write(path, "")) return false;
    memset(name, '2', 64); name[64] = 0;
    (void)snprintf(path, sizeof(path), "%s/build/dev-obj/epochs/%s/.leases/unknown", repo, name);
    if (!hgt_write(path, "unverifiable\n")) return false;
    memset(name, '3', 64);
    (void)snprintf(path, sizeof(path), "%s/build/dev-obj/epochs/%s/.unverified", repo, name);
    return hgt_write(path, "unknown\n");
}
static bool hgt_epoch_exists(const char *repo, char digit, bool candidate)
{
    char name[65], path[2048]; memset(name, digit, 64); name[64] = 0;
    (void)snprintf(path, sizeof(path), "%s/build/%s/epochs/%s", repo,
        candidate ? "bin/dev" : "dev-obj", name);
    return hgt_exists(path);
}
static bool hgt_epoch_select_keep(const char *repo, char digit, int keep, bool apply, size_t expected)
{
    char selector[80];
    memcpy(selector, "dev-obj:", 8); memset(selector + 8, digit, 64); selector[72] = 0;
    struct json_value out; json_init(&out); json_set_object(&out);
    bool ok = host_gc_epochs_selected(repo, keep, apply, selector, &out);
    const struct json_value *rows = json_get(&out, "epochs");
    ok = ok && rows && rows->type == JSON_ARR && json_size(rows) == expected &&
         json_get_int(json_get(&out, "profiles_refused")) == 0;
    json_free(&out); return ok;
}
static bool hgt_epoch_select(const char *repo, char digit, bool apply, size_t expected)
{ return hgt_epoch_select_keep(repo, digit, 1, apply, expected); }
static bool hgt_epoch_bad_input(struct json_value *in, const char *repo, int mode)
{
    char selector[80];
    memcpy(selector, "dev-obj:", 8); memset(selector + 8, '1', 64); selector[72] = 0;
    bool ok = json_push_kv_bool(in, "apply", true);
    if (mode != 0) ok = ok && json_push_kv_str(in, "checkout", repo);
    if (mode == 2) ok = ok && json_push_kv_int(in, "epoch", 1);
    else ok = ok && json_push_kv_str(in, "epoch", mode == 0 || mode == 4 ? selector : mode == 3 ? "" : "dev-obj:bad");
    if (mode == 0 || mode == 4) {
        struct json_value roots; json_init(&roots); json_set_array(&roots);
        struct json_value root; json_init(&root); json_set_str(&root, repo);
        ok = ok && json_push_back(&roots, &root) && json_push_kv(in, "roots", &roots);
        json_free(&root); json_free(&roots);
    }
    return ok;
}
static bool hgt_epoch_bad_request(const char *repo, int mode)
{
    struct json_value in; json_init(&in); json_set_object(&in);
    struct zcl_command_reply reply; zcl_command_reply_init(&reply, "zcl.host_gc.v1");
    bool ok = hgt_epoch_bad_input(&in, repo, mode);
    if (ok) {
        struct zcl_command_request req = {.input = &in};
        zcl_native_handle_ops_host_gc(&req, &reply);
        ok = reply.status == ZCL_COMMAND_STATUS_FAILED &&
             !strcmp(reply.error.code, "host_gc.epochs_refused");
    }
    zcl_command_reply_free(&reply); json_free(&in);
    return ok && hgt_epoch_exists(repo, '1', false) && hgt_epoch_exists(repo, '4', false);
}
static int hgt_epoch_selected_tests(const char *tmp)
{
    int failures = 0;
    TEST("epoch GC exact selection narrows apply and recovery") {
        char repo[2048], name[65], object[2200], stage[2200], marker[2200], session[2300];
        (void)snprintf(repo, sizeof(repo), "%s/epoch-selected", tmp);
        ASSERT(hgt_epoch_setup(repo));
        for (int i = 0; i < 5; ++i) ASSERT(hgt_epoch_bad_request(repo, i));
        ASSERT(!host_gc_epoch_selector_valid("unknown:0000000000000000000000000000000000000000000000000000000000000000"));
        ASSERT(hgt_epoch_select(repo, '5', true, 0)); /* current */
        ASSERT(hgt_epoch_select(repo, '2', true, 0)); /* leased */
        ASSERT(hgt_epoch_exists(repo, '5', false) && hgt_epoch_exists(repo, '2', false));
        memset(name, '4', 64); name[64] = 0;
        (void)snprintf(object, sizeof(object), "%s/build/dev-obj/epochs/%s", repo, name);
        struct timespec newest[2] = {{.tv_sec = 2000000000}, {.tv_sec = 2000000000}};
        ASSERT(utimensat(AT_FDCWD, object, newest, 0) == 0);
        ASSERT(hgt_epoch_select_keep(repo, '4', 2, true, 0));
        ASSERT(hgt_epoch_exists(repo, '4', false) && hgt_epoch_exists(repo, '4', true));
        memset(name, '6', 64); name[64] = 0;
        ASSERT(hgt_epoch_dir(repo, '6', false));
        (void)snprintf(object, sizeof(object), "%s/build/dev-obj/epochs/%s", repo, name);
        (void)snprintf(stage, sizeof(stage), "%s/build/dev-obj/epochs/.gc-%s", repo, name);
        (void)snprintf(marker, sizeof(marker), "%s/build/dev-obj/epochs/.gc-%s.session", repo, name);
        (void)snprintf(session, sizeof(session), "%s/.build-session", object);
        ASSERT(link(session, marker) == 0); ASSERT(rename(object, stage) == 0);
        ASSERT(hgt_epoch_dir(repo, '7', false));
        memset(name, '7', 64);
        (void)snprintf(object, sizeof(object), "%s/build/dev-obj/epochs/%s", repo, name);
        char other_stage[2200], other_marker[2200];
        (void)snprintf(other_stage, sizeof(other_stage), "%s/build/dev-obj/epochs/.gc-%s", repo, name);
        (void)snprintf(other_marker, sizeof(other_marker), "%s/build/dev-obj/epochs/.gc-%s.session", repo, name);
        (void)snprintf(session, sizeof(session), "%s/.build-session", object);
        ASSERT(link(session, other_marker) == 0); ASSERT(rename(object, other_stage) == 0);
        ASSERT(hgt_epoch_select(repo, '1', true, 1));
        ASSERT(!hgt_epoch_exists(repo, '1', false) && !hgt_epoch_exists(repo, '1', true));
        ASSERT(hgt_epoch_exists(repo, '4', false) && hgt_epoch_exists(repo, '4', true));
        ASSERT(hgt_exists(stage) && hgt_exists(marker));
        ASSERT(hgt_epoch_select(repo, '1', true, 0)); /* absent is not removal */
        ASSERT(hgt_epoch_select(repo, '6', true, 0));
        ASSERT(!hgt_exists(stage) && !hgt_exists(marker));
        ASSERT(hgt_exists(other_stage) && hgt_exists(other_marker));
        PASS();
    } _test_next:;
    return failures;
}
static bool hgt_epoch_downgrade(const char *repo)
{
    if (!hgt_epoch_producer(repo, false)) return false;
    struct json_value out; json_init(&out); json_set_object(&out);
    bool ok = host_gc_epochs(repo, 1, false, &out) &&
        !json_get_bool(json_get(&out, "producer_compatible")) && hgt_epoch_exists(repo, '1', false);
    json_free(&out); json_init(&out); json_set_object(&out);
    ok = !host_gc_epochs(repo, 1, true, &out) && hgt_epoch_exists(repo, '1', false) && ok;
    json_free(&out);
    return hgt_epoch_producer(repo, true) && ok;
}
static bool hgt_epoch_mode(const char *repo, bool apply, size_t expected)
{
    struct json_value out; json_init(&out); json_set_object(&out);
    bool ok = host_gc_epochs(repo, 1, apply, &out);
    const struct json_value *rows = json_get(&out, "epochs");
    ok = ok && rows && rows->type == JSON_ARR && rows->num_children == expected &&
        json_get_int(json_get(&out, "profiles_refused")) == 0;
    json_free(&out); return ok;
}
static bool hgt_epoch_missing_current(const char *repo, const char *stage, const char *marker, bool candidate)
{
    char name[65], current[2048], saved[2056]; memset(name, '5', 64); name[64] = 0;
    (void)snprintf(current, sizeof(current), "%s/build/%s/epochs/%s", repo, candidate ? "bin/dev" : "dev-obj", name);
    (void)snprintf(saved, sizeof(saved), "%s.saved", current);
    if (rename(current, saved) != 0) return false;
    struct json_value out; json_init(&out); json_set_object(&out);
    bool ok = host_gc_epochs(repo, 1, true, &out) &&
        json_get_int(json_get(&out, "profiles_refused")) == 1 && hgt_exists(stage) && hgt_exists(marker);
    json_free(&out);
    if (rename(saved, current) != 0) ok = false;
    return ok;
}
static bool hgt_epoch_recovery(const char *repo)
{
    char name[65], object[2048], candidate[2048], stage[2048], marker[2048], session[2100];
    memset(name, '6', 64); name[64] = 0;
    if (!hgt_epoch_dir(repo, '6', false) || !hgt_epoch_dir(repo, '6', true)) return false;
    (void)snprintf(object, sizeof(object), "%s/build/dev-obj/epochs/%s", repo, name);
    (void)snprintf(candidate, sizeof(candidate), "%s/build/bin/dev/epochs/%s", repo, name);
    (void)snprintf(stage, sizeof(stage), "%s/build/dev-obj/epochs/.gc-%s", repo, name);
    (void)snprintf(marker, sizeof(marker), "%s/build/dev-obj/epochs/.gc-%s.session", repo, name);
    (void)snprintf(session, sizeof(session), "%s/.build-session", object);
    if (!zcl_tree_remove(candidate).ok || link(session, marker) != 0 || rename(object, stage) != 0) return false;
    (void)snprintf(session, sizeof(session), "%s/.build-session", stage);
    if (unlink(session) != 0) return false;
    (void)snprintf(session, sizeof(session), "%s/.leases", stage);
    if (rmdir(session) != 0 || (!hgt_epoch_missing_current(repo, stage, marker, true) ||
        !hgt_epoch_missing_current(repo, stage, marker, false))) return false;
    struct json_value out; json_init(&out); json_set_object(&out);
    bool ok = host_gc_epochs(repo, 1, true, &out) &&
        json_get_int(json_get(&out, "pending_recovery")) == 1 &&
        json_get_int(json_get(&out, "profiles_refused")) == 0 && !hgt_exists(stage) && !hgt_exists(marker);
    json_free(&out); return ok;
}
static bool hgt_epoch_locked(const char *repo)
{
    char path[2048]; (void)snprintf(path, sizeof(path), "%s/build/dev-obj/.epoch-gc.lock", repo);
    int fd = open(path, O_RDONLY);
    if (fd < 0) return false;
    bool ok = flock(fd, LOCK_EX | LOCK_NB) == 0;
    struct json_value out; json_init(&out); json_set_object(&out);
    ok = ok && host_gc_epochs(repo, 1, true, &out) &&
        json_get_int(json_get(&out, "profiles_refused")) == 1 && hgt_epoch_exists(repo, '1', false);
    json_free(&out); (void)flock(fd, LOCK_UN); close(fd); return ok;
}
static bool hgt_epoch_fifo(const char *repo)
{
    char current[2048], saved[2056];
    (void)snprintf(current, sizeof(current), "%s/build/dev-obj/.current-epoch", repo);
    (void)snprintf(saved, sizeof(saved), "%s.saved", current);
    if (rename(current, saved) != 0) return false;
    bool ok = mkfifo(current, 0600) == 0;
    struct json_value out; json_init(&out); json_set_object(&out);
    if (ok) ok = host_gc_epochs(repo, 1, false, &out) &&
        json_get_int(json_get(&out, "profiles_refused")) == 1;
    json_free(&out);
    if (unlink(current) != 0 || rename(saved, current) != 0) ok = false;
    return ok;
}
static bool hgt_epoch_candidate_retry(const char *repo)
{
    char name[65], candidate[2048]; memset(name, '8', 64); name[64] = 0;
    if (!hgt_epoch_dir(repo, '8', false) || !hgt_epoch_dir(repo, '8', true)) return false;
    (void)snprintf(candidate, sizeof(candidate), "%s/build/bin/dev/epochs/%s", repo, name);
    return zcl_tree_remove(candidate).ok && hgt_epoch_mode(repo, true, 1) &&
        !hgt_epoch_exists(repo, '8', false);
}
static bool hgt_epoch_tracked(const char *repo)
{
    if (!hgt_epoch_dir(repo, '7', false) || !hgt_epoch_dir(repo, '7', true)) return false;
    char name[65], path[512], foreign[1024]; memset(name, '7', 64); name[64] = 0;
    (void)snprintf(path, sizeof(path), "build/dev-obj/epochs/%s/.build-session", name);
    const char *add[] = { "add", "-f", "--", path, NULL };
    const char *commit[] = { "-c", "user.name=z23-test", "-c", "user.email=z23@example.invalid",
        "-c", "commit.gpgsign=false", "commit", "-q", "-m", "tracked build", NULL };
    const char *remove[] = { "rm", "--cached", "-q", "--", path, NULL };
    if (!hgt_git(repo, add) || !hgt_git(repo, commit) || !hgt_git(repo, remove)) return false;
    (void)snprintf(foreign, sizeof(foreign), "%s/unrelated-index", repo);
    if (setenv("GIT_INDEX_FILE", foreign, 1) != 0) return false;
    struct json_value out; json_init(&out); json_set_object(&out);
    bool ok = !host_gc_epochs(repo, 1, true, &out) && hgt_epoch_exists(repo, '7', false) &&
        hgt_epoch_exists(repo, '7', true);
    json_free(&out);
    if (unsetenv("GIT_INDEX_FILE") != 0) ok = false;
    return ok;
}
static bool hgt_epoch_applied(const char *repo)
{
    return hgt_epoch_mode(repo, true, 2) && !hgt_epoch_exists(repo, '1', false) &&
        !hgt_epoch_exists(repo, '1', true) && !hgt_epoch_exists(repo, '4', false) &&
        !hgt_epoch_exists(repo, '4', true) && hgt_epoch_exists(repo, '2', false) &&
        hgt_epoch_exists(repo, '3', false) && hgt_epoch_exists(repo, '5', false);
}
static bool hgt_build_retired(const char *repo)
{
    return !hgt_epoch_exists(repo, '1', false) && !hgt_epoch_exists(repo, '4', true) &&
        hgt_epoch_exists(repo, '2', false) && hgt_epoch_exists(repo, '3', false) &&
        hgt_epoch_exists(repo, '5', true);
}

static bool hgt_build_cleanup(const char *tmp)
{
    char repo[1024];
    (void)snprintf(repo, sizeof(repo), "%s/build-cleanup", tmp);
    struct ba_config cfg = { .epoch_keep = 1 };
    int64_t removed = -1;
    if (!hgt_epoch_setup(repo) ||
        strcmp(ba_finish_epochs(&cfg, repo, 3, &removed), "skipped") ||
        removed != 0 || !hgt_epoch_exists(repo, '1', false))
        return false;
    cfg.keep_scratch = true;
    if (strcmp(ba_finish_epochs(&cfg, repo, 0, &removed), "disabled") ||
        removed != 0 || !hgt_epoch_exists(repo, '4', true))
        return false;
    cfg.keep_scratch = false;
    cfg.epoch_keep = 3;
    if (strcmp(ba_finish_epochs(&cfg, repo, 0, &removed), "ok") ||
        removed != 0 || !hgt_epoch_exists(repo, '1', false))
        return false;
    cfg.epoch_keep = 1;
    return !strcmp(ba_finish_epochs(&cfg, repo, 0, &removed), "ok") && removed == 2 &&
        hgt_build_retired(repo) &&
        !strcmp(ba_finish_epochs(&cfg, repo, 0, &removed), "ok") && removed == 0;
}

static int hgt_epoch_tests(const char *tmp)
{
    int failures = 0; char repo[1024];
    (void)snprintf(repo, sizeof(repo), "%s/epoch-checkout", tmp);
    bool ok = hgt_epoch_setup(repo);
    if (ok) ok = hgt_epoch_downgrade(repo);
    if (ok) ok = hgt_epoch_fifo(repo) && hgt_epoch_locked(repo);
    if (ok) ok = hgt_epoch_mode(repo, false, 2) && hgt_epoch_exists(repo, '1', false) &&
        hgt_epoch_exists(repo, '4', true);
    if (ok) ok = hgt_epoch_applied(repo);
    if (ok) ok = hgt_epoch_recovery(repo);
    if (ok) ok = hgt_epoch_candidate_retry(repo);
    if (ok) ok = hgt_epoch_tracked(repo);
    if (ok) ok = hgt_build_cleanup(tmp);
    TEST("epoch GC dry run and paired apply preserve active and uncertain epochs") { ASSERT(ok); PASS(); } _test_next:;
    return failures;
}
#else
static int hgt_epoch_tests(const char *tmp) { (void)tmp; return 0; }
#endif

/* A fixture directory without a build tree cannot qualify for epoch cleanup. */
static bool hgt_epoch_refusal(const char *tmp)
{
    struct json_value in;
    struct zcl_command_reply reply;
    json_init(&in);
    json_set_object(&in);
    zcl_command_reply_init(&reply, "zcl.host_gc.v1");
    bool ok = json_push_kv_str(&in, "checkout", tmp) && json_push_kv_int(&in, "epoch_keep", 1);
    if (ok) {
        struct zcl_command_request request = { .input = &in };
        zcl_native_handle_ops_host_gc(&request, &reply);
#if defined(__linux__)
        const char *reason = "safe explicit checkout";
#else
        const char *reason = "supported only on Linux";
#endif
        ok = reply.status == ZCL_COMMAND_STATUS_FAILED && !strcmp(reply.error.code, "host_gc.epochs_refused") &&
             strstr(reply.error.message, reason) != NULL && !json_get(&reply.data, "classes");
    }
    json_free(&in);
    zcl_command_reply_free(&reply);
    return ok;
}

static int hgt_script_tests(const char *tmp)
{
    int failures = 0;
    if (!hgt_pin_quarantine(tmp)) {
        fprintf(stderr, "host gc: rollback pin quarantine fixture failed\n");
        ++failures;
    }
    if (!hgt_warning_test(tmp)) {
        fprintf(stderr, "host gc: warning fixture failed\n");
        ++failures;
    }
    if (!hgt_script_isolated(tmp)) {
        fprintf(stderr, "host gc: selftest escaped isolated Git environment\n");
        ++failures;
    }
    if (!hgt_shell_floor(tmp)) {
        fprintf(stderr, "host gc: pressured shell age-floor fixture failed\n");
        ++failures;
    }

    return failures;
}

#if defined(__linux__)
static int hgt_spare_test(void)
{
    int failures = 0;
    TEST("host gc: spare cleanup preserves index and honors lock") {
        char tmpdir[HGT_PATH], base[HGT_PATH], index[HGT_PATH], spare[HGT_PATH], lockpath[HGT_PATH], sentinel[HGT_PATH], owner[HGT_PATH], history[HGT_PATH];
        ASSERT(test_mkdtemp(tmpdir, sizeof(tmpdir), "host_gc_spare") != NULL);
        ASSERT(snprintf(base, sizeof(base), "%s/repo", tmpdir) > 0);
        ASSERT(hgt_make_repo(base));
        struct json_value refused;
        json_init(&refused); json_set_object(&refused);
        ASSERT(!host_gc_spare(tmpdir, 1, true, &refused));
        json_free(&refused);
        ASSERT(snprintf(index, sizeof(index), "%s/.codeindex", base) > 0);
        ASSERT(mkdir(index, 0700) == 0);
        ASSERT(snprintf(spare, sizeof(spare), "%s/index.kv.spare", index) > 0);
        ASSERT(snprintf(lockpath, sizeof(lockpath), "%s/rebuild.lock", index) > 0);
        ASSERT(snprintf(sentinel, sizeof(sentinel), "%s/index.kv", index) > 0);
        ASSERT(snprintf(history, sizeof(history), "%s/kpi.chainlog", index) > 0);
        ASSERT(snprintf(owner, sizeof(owner), "%s/owner.v1", index) > 0);
        int keep = open(sentinel, O_CREAT | O_WRONLY | O_EXCL, 0600);
        ASSERT(keep >= 0); ASSERT(write(keep, "index", 5) == 5); ASSERT(close(keep) == 0);
        keep = open(history, O_CREAT | O_WRONLY | O_EXCL, 0600);
        ASSERT(keep >= 0); ASSERT(write(keep, "history", 7) == 7); ASSERT(close(keep) == 0);
        int fd = open(spare, O_CREAT | O_WRONLY | O_EXCL, 0600);
        ASSERT(fd >= 0); ASSERT(write(fd, "x", 1) == 1); ASSERT(close(fd) == 0);
        int lock = open(lockpath, O_CREAT | O_RDWR | O_EXCL, 0600);
        ASSERT(lock >= 0);
        struct json_value out;
        json_init(&out); json_set_object(&out);
        ASSERT(host_gc_spare(base, 1, true, &out));
        ASSERT(json_get(&out, "state")); ASSERT(!strcmp(json_get_str(json_get(&out, "state")), "too_young"));
        json_free(&out);
        struct timespec ts[2] = {{.tv_sec = 1}, {.tv_sec = 1}};
        ASSERT(utimensat(AT_FDCWD, spare, ts, 0) == 0);
        keep = open(owner, O_CREAT | O_WRONLY | O_EXCL, 0600);
        ASSERT(keep >= 0); ASSERT(close(keep) == 0);
        json_init(&out); json_set_object(&out);
        ASSERT(host_gc_spare(base, 1, true, &out));
        ASSERT(json_get(&out, "state")); ASSERT(!strcmp(json_get_str(json_get(&out, "state")), "owner_present"));
        json_free(&out); ASSERT(unlink(owner) == 0);
        ASSERT(flock(lock, LOCK_EX | LOCK_NB) == 0);
        json_init(&out); json_set_object(&out);
        ASSERT(host_gc_spare(base, 1, true, &out));
        ASSERT(json_get(&out, "state")); ASSERT(!strcmp(json_get_str(json_get(&out, "state")), "lock_unavailable"));
        json_free(&out); ASSERT(flock(lock, LOCK_UN) == 0);
        json_init(&out); json_set_object(&out);
        ASSERT(host_gc_spare(base, 1, false, &out));
        ASSERT(json_get(&out, "state")); ASSERT(!strcmp(json_get_str(json_get(&out, "state")), "eligible"));
        ASSERT(access(spare, F_OK) == 0); json_free(&out);
        json_init(&out); json_set_object(&out);
        ASSERT(host_gc_spare(base, 1, true, &out));
        ASSERT(json_get(&out, "state")); ASSERT(!strcmp(json_get_str(json_get(&out, "state")), "removed"));
        ASSERT(access(spare, F_OK) != 0); ASSERT(access(lockpath, F_OK) == 0);
        char buf[8] = {0};
        keep = open(sentinel, O_RDONLY); ASSERT(keep >= 0); ASSERT(read(keep, buf, 5) == 5); ASSERT(!memcmp(buf, "index", 5)); close(keep);
        keep = open(history, O_RDONLY); ASSERT(keep >= 0); ASSERT(read(keep, buf, 7) == 7); ASSERT(!memcmp(buf, "history", 7)); close(keep);
        ASSERT(symlink("index.kv", spare) == 0);
        json_free(&out); json_init(&out); json_set_object(&out);
        ASSERT(host_gc_spare(base, 1, true, &out));
        ASSERT(json_get(&out, "state")); ASSERT(!strcmp(json_get_str(json_get(&out, "state")), "spare_unavailable"));
        ASSERT(unlink(spare) == 0); ASSERT(link(sentinel, spare) == 0);
        json_free(&out); json_init(&out); json_set_object(&out);
        ASSERT(host_gc_spare(base, 1, true, &out));
        ASSERT(json_get(&out, "state")); ASSERT(!strcmp(json_get_str(json_get(&out, "state")), "spare_unavailable"));
        json_free(&out); close(lock); PASS();
    }
    if (0) { _test_next: ; }
    return failures;
}
#endif

int test_host_gc(void)
{
    struct hgt_env saved_env;
    if (!hgt_env_clear(&saved_env)) {
        (void)hgt_env_restore(&saved_env);
        fprintf(stderr, "host gc: cannot isolate Git environment\n");
        return 1;
    }
    int failures = 0;
    char tmp[HGT_PATH] = "", repo[HGT_PATH] = "", pool[HGT_PATH] = "";
    char fake[HGT_PATH] = "", blk[HGT_PATH] = "";
    char inuse[HGT_PATH] = "", locked[HGT_PATH] = "", orphan[HGT_PATH] = "";
    char left_pool[HGT_PATH] = "", left_gen[HGT_PATH] = "";
    char left_out[HGT_PATH] = "";
    char stuck_pool[HGT_PATH] = "", stuck_gen[HGT_PATH] = "";
    char donor_pool[HGT_PATH] = "", d_a_old[HGT_PATH] = "";
    char d_a_new[HGT_PATH] = "", d_b[HGT_PATH] = "", d_c[HGT_PATH] = "";
    pid_t occupant = -1;

#if defined(__linux__)
    failures += hgt_spare_test();
#endif

    TEST("host gc: the fixture repository and its three generations build") {
        static const char *const lock[] = { "worktree", "lock", NULL, NULL };
        const char *lock_args[4];
        ASSERT(test_mkdtemp(tmp, sizeof(tmp), "host_gc") != NULL);
        (void)snprintf(repo, sizeof(repo), "%s/repo", tmp);
        (void)snprintf(pool, sizeof(pool), "%s/pool", tmp);
        ASSERT(hgt_make_repo(repo));
        ASSERT(mkdir(pool, 0700) == 0);
        ASSERT(hgt_add_gen(repo, pool, "gen-inuse", inuse, sizeof(inuse)));
        ASSERT(hgt_add_gen(repo, pool, "gen-locked", locked, sizeof(locked)));
        ASSERT(hgt_add_gen(repo, pool, "gen-orphan", orphan, sizeof(orphan)));
        lock_args[0] = lock[0];
        lock_args[1] = lock[1];
        lock_args[2] = locked;
        lock_args[3] = NULL;
        ASSERT(hgt_git(repo, lock_args));
        ASSERT(hgt_backdate(orphan, 48));
        occupant = hgt_occupy(inuse);
        ASSERT(occupant > 0);
        PASS();
    }

    failures += hgt_inventory_tests(pool, inuse, locked, orphan);
#if defined(__APPLE__)
    failures += hgt_vnode_error_tests(pool, orphan);
#endif
    failures += hgt_handler_tests(pool, inuse, locked, orphan);

    TEST("host gc: dry run labels in_use, locked and reapable, and moves nothing") {
        struct host_gc_request req;
        struct host_gc_report report;
        const struct host_gc_class *cls;
        hgt_seed_request(&req, pool);
        ASSERT(host_gc_run(&req, &report));
        cls = hgt_class(&report, "z23p");
        ASSERT(cls != NULL);
        ASSERT_EQ(cls->registered, 3);
        ASSERT_EQ(cls->in_use, 1);
        ASSERT_EQ(cls->locked, 1);
        ASSERT_EQ(cls->reapable, 1);
        ASSERT_EQ(cls->too_young, 0);
        ASSERT_EQ(cls->need_review, 0);
        ASSERT(cls->bytes_reclaimable > 0);
        ASSERT_EQ(cls->bytes_reclaimed, (uint64_t)0);
        ASSERT(hgt_exists(inuse) && hgt_exists(locked) && hgt_exists(orphan));
        PASS();
    }

    TEST("host gc: a stale pool directory does not disable the whole pool") {
        struct host_gc_request req;
        struct host_gc_report report;
        const struct host_gc_class *cls;
        char stale[HGT_PATH];
        char dotgit[HGT_PATH];
        FILE *f;
        /* Administrative gitdir already gone: git answers nothing from inside
         * it, and the outcome must not depend on readdir order. */
        (void)snprintf(stale, sizeof(stale), "%s/gen-stale", pool);
        (void)snprintf(dotgit, sizeof(dotgit), "%s/.git", stale);
        ASSERT(mkdir(stale, 0700) == 0);
        f = fopen(dotgit, "wb");
        ASSERT(f != NULL);
        ASSERT(fputs("gitdir: /nonexistent/worktrees/gen-stale\n", f) != EOF);
        ASSERT(fclose(f) == 0);
        hgt_seed_request(&req, pool);
        ASSERT(host_gc_run(&req, &report));
        cls = hgt_class(&report, "z23p");
        ASSERT(cls != NULL);
        ASSERT_STR_EQ(cls->repo, repo);
        ASSERT_EQ(cls->registered, 3);
        ASSERT_EQ(report.nrefusals, (size_t)0);
        /* Unregistered by git, so never a candidate and never removed. */
        ASSERT(hgt_exists(stale));
        PASS();
    }

    TEST("host gc: the age floor keeps everything when nothing is old enough") {
        struct host_gc_request req;
        struct host_gc_report report;
        const struct host_gc_class *cls;
        hgt_seed_request(&req, pool);
        req.floor_hours = 96;
        ASSERT(host_gc_run(&req, &report));
        cls = hgt_class(&report, "z23p");
        ASSERT(cls != NULL);
        ASSERT_EQ(cls->registered, 3);
        ASSERT_EQ(cls->reapable, 0);
        ASSERT_EQ(cls->too_young, 1);
        ASSERT_EQ(cls->in_use, 1);
        ASSERT_EQ(cls->locked, 1);
        ASSERT(hgt_exists(orphan));
        PASS();
    }

    TEST("host gc: apply reclaims the orphan and nothing else") {
        struct host_gc_request req;
        struct host_gc_report report;
        const struct host_gc_class *cls;
        hgt_seed_request(&req, pool);
        req.apply = true;
        ASSERT(host_gc_run(&req, &report));
        cls = hgt_class(&report, "z23p");
        ASSERT(cls != NULL);
        ASSERT_EQ(cls->reapable, 1);
        ASSERT(cls->bytes_reclaimed > 0);
        ASSERT(!hgt_exists(orphan));
        ASSERT(hgt_exists(inuse));
        ASSERT(hgt_exists(locked));
        PASS();
    }

    TEST("host gc: a generation git leaves behind is finished, not abandoned") {
        struct host_gc_request req;
        struct host_gc_report report;
        const struct host_gc_class *cls;
        char frozen[HGT_PATH];
        char vendor[HGT_PATH], vendor_git[HGT_PATH], vendor_head[HGT_PATH];
        /* A generation shaped like a real one. `out/` is read-only build
         * scratch: git's removal stops there and unregisters the worktree
         * anyway. `vendor/.git` is a directory (vendored submodule shape).
         * Both are .gitignore'd, so git still calls the generation clean. */
        (void)snprintf(left_pool, sizeof(left_pool), "%s/pool-left", tmp);
        ASSERT(mkdir(left_pool, 0700) == 0);
        ASSERT(hgt_add_gen(repo, left_pool, "gen-left", left_gen,
                           sizeof(left_gen)));
        (void)snprintf(vendor, sizeof(vendor), "%s/vendor", left_gen);
        (void)snprintf(vendor_git, sizeof(vendor_git), "%s/.git", vendor);
        (void)snprintf(vendor_head, sizeof(vendor_head), "%s/HEAD",
                       vendor_git);
        (void)snprintf(left_out, sizeof(left_out), "%s/out", left_gen);
        (void)snprintf(frozen, sizeof(frozen), "%s/frozen.txt", left_out);
        ASSERT(mkdir(vendor, 0700) == 0);
        ASSERT(mkdir(vendor_git, 0700) == 0);
        ASSERT(hgt_write(vendor_head, "ref: refs/heads/main\n"));
        ASSERT(mkdir(left_out, 0700) == 0);
        ASSERT(hgt_write(frozen, "build output\n"));
        ASSERT(chmod(left_out, 0500) == 0);
        ASSERT(hgt_backdate(left_gen, 48));
        hgt_seed_request(&req, left_pool);
        req.apply = true;
        ASSERT(host_gc_run(&req, &report));
        cls = hgt_class(&report, "z23p");
        ASSERT(cls != NULL);
        ASSERT_EQ(cls->registered, 1);
        ASSERT_EQ(cls->reapable, 1);
        ASSERT_EQ(cls->need_review, 0);
        ASSERT(cls->bytes_reclaimed > 0);
        ASSERT_EQ(report.nrefusals, (size_t)0);
        ASSERT(!hgt_exists(left_gen));
        PASS();
    }

    TEST("host gc: a generation nothing can remove is refused by name") {
        struct host_gc_request req;
        struct host_gc_report report;
        const struct host_gc_class *cls;
        const char *reason;
        /* The pool directory is read-only, so the generation's final rmdir is
         * impossible; it must be named in refusals[], never silent. */
        (void)snprintf(stuck_pool, sizeof(stuck_pool), "%s/pool-stuck", tmp);
        ASSERT(mkdir(stuck_pool, 0700) == 0);
        ASSERT(hgt_add_gen(repo, stuck_pool, "gen-stuck", stuck_gen,
                           sizeof(stuck_gen)));
        ASSERT(hgt_backdate(stuck_gen, 48));
        /* Establish the complete synthetic inventory before making its
         * parent read-only; otherwise this tests inventory refusal instead
         * of the intended final-rmdir failure. */
        hgt_seed_request(&req, stuck_pool);
        ASSERT(hgt_exists(req.proc_root));
        ASSERT(chmod(stuck_pool, 0500) == 0);
        req.apply = true;
        ASSERT(host_gc_run(&req, &report));
        ASSERT(chmod(stuck_pool, 0700) == 0);
        cls = hgt_class(&report, "z23p");
        ASSERT(cls != NULL);
        ASSERT_EQ(cls->registered, 1);
        ASSERT_EQ(cls->reapable, 0);
        ASSERT_EQ(cls->need_review, 1);
        ASSERT_EQ(cls->bytes_reclaimed, (uint64_t)0);
        reason = hgt_refusal(&report, stuck_gen);
        ASSERT(reason != NULL);
        ASSERT_EQ(strncmp(reason, "remove_failed:", 14), 0);
        ASSERT(hgt_exists(stuck_gen));
        PASS();
    }

    TEST("host gc: the newest complete generation per identity is kept as the warm donor") {
        struct host_gc_request req;
        struct host_gc_report report;
        const struct host_gc_class *cls;
        /* Four finished, idle, clean generations past the age floor. The
         * newest of each identity survives, at most two across the pool; the
         * superseded aa generation and the oldest cc are reaped. */
        (void)snprintf(donor_pool, sizeof(donor_pool), "%s/pool-donor", tmp);
        ASSERT(mkdir(donor_pool, 0700) == 0);
        ASSERT(hgt_add_donor(repo, donor_pool, "d-a-old", "aa", 100, d_a_old,
                             sizeof(d_a_old)));
        ASSERT(hgt_add_donor(repo, donor_pool, "d-a-new", "aa", 400, d_a_new,
                             sizeof(d_a_new)));
        ASSERT(hgt_add_donor(repo, donor_pool, "d-b", "bb", 300, d_b,
                             sizeof(d_b)));
        ASSERT(hgt_add_donor(repo, donor_pool, "d-c", "cc", 200, d_c,
                             sizeof(d_c)));
        hgt_seed_request(&req, donor_pool);
        req.apply = true;
        ASSERT(host_gc_run(&req, &report));
        cls = hgt_class(&report, "z23p");
        ASSERT(cls != NULL);
        ASSERT_EQ(cls->registered, 4);
        ASSERT_EQ(cls->reapable, 2);
        ASSERT_EQ(cls->in_use, 2);
        ASSERT_EQ(cls->need_review, 0);
        ASSERT(hgt_exists(d_a_new));
        ASSERT(hgt_exists(d_b));
        ASSERT(!hgt_exists(d_a_old));
        ASSERT(!hgt_exists(d_c));
        PASS();
    }

    TEST("host gc: every protected leaf is refused by name, never swept") {
        struct host_gc_request req;
        char reason[HOST_GC_REASON_CAP];
        char expect[HOST_GC_REASON_CAP];
        char datadir[HGT_PATH];
        char fixture_home[HGT_PATH];
        size_t nleaves = host_gc_protected_leaf_count();
        /* Walks host_gc_paths.c's protected-leaf table
         * (host_gc_protected_leaf): every protected tree, including the live
         * datadir names, is refused by name without stat(), under this test's
         * throwaway home and without spelling those names as literals. */
        (void)snprintf(fixture_home, sizeof(fixture_home),
                       "%s/fixture-home", tmp);
        hgt_seed_request(&req, pool);
        (void)snprintf(req.home, sizeof(req.home), "%s", fixture_home);
        ASSERT(nleaves > 0);
        for (size_t i = 0; i < nleaves; i++) {
            const char *leaf = host_gc_protected_leaf(i);
            ASSERT(leaf != NULL);
            (void)snprintf(datadir, sizeof(datadir), "%s/%s", fixture_home,
                           leaf);
            ASSERT(host_gc_path_protected(&req, "", datadir, reason,
                                          sizeof(reason)));
            (void)snprintf(expect, sizeof(expect), "protected_tree:%s",
                           leaf);
            ASSERT_STR_EQ(reason, expect);
        }
        PASS();
    }

    TEST("host gc: a directory holding block files is refused by contents") {
        struct host_gc_request req;
        struct host_gc_report report;
        const char *reason;
        FILE *f;
        (void)snprintf(fake, sizeof(fake), "%s/looks-like-a-pool", tmp);
        (void)snprintf(blk, sizeof(blk), "%s/blk00000.dat", fake);
        ASSERT(mkdir(fake, 0700) == 0);
        f = fopen(blk, "wb");
        ASSERT(f != NULL);
        ASSERT(fclose(f) == 0);
        hgt_seed_request(&req, fake);
        ASSERT(host_gc_run(&req, &report));
        reason = hgt_refusal(&report, fake);
        ASSERT(reason != NULL);
        ASSERT_STR_EQ(reason, "holds_chain_data");
        ASSERT(hgt_exists(blk));
        PASS();
    }

    failures += !hgt_epoch_refusal(tmp);
    failures += hgt_epoch_tests(tmp);
#if defined(__linux__)
    failures += hgt_epoch_selected_tests(tmp);
#endif
    failures += hgt_archive_tests(tmp);
    failures += hgt_disposable_tests(tmp);
    failures += hgt_route_tests();
    failures += hgt_script_tests(tmp);
    failures += !hgt_spaced_worktree(tmp);

_test_next:;
    /* Restore both read-only fixture directories so the recursive cleanup can run. */
    if (stuck_pool[0])
        (void)chmod(stuck_pool, 0700);
    if (left_out[0])
        (void)chmod(left_out, 0700);
    if (occupant > 0) {
        (void)kill(occupant, SIGKILL);
        (void)waitpid(occupant, NULL, 0);
    }
    if (locked[0]) {
        static const char *const unlock[] = { "worktree", "unlock", NULL,
                                              NULL };
        const char *args[4];
        args[0] = unlock[0];
        args[1] = unlock[1];
        args[2] = locked;
        args[3] = NULL;
        (void)hgt_git(repo, args);
    }
    if (tmp[0])
        (void)test_rm_rf_recursive(tmp);
    if (!hgt_env_restore(&saved_env)) {
        fprintf(stderr, "host gc: cannot restore Git environment\n");
        ++failures;
    }
    if (failures == 0)
        printf("test_host_gc: all passed\n");
    else
        printf("test_host_gc: %d FAILED\n", failures);
    return failures;
}
