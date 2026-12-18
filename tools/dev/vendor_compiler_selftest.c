/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * purpose: Exercise compiler path normalization and native machine identity. */
#if !defined(_WIN32) && !defined(_DEFAULT_SOURCE)
#define _DEFAULT_SOURCE
#endif
#if defined(_WIN32)
#include <stdio.h>
#else
#if defined(__APPLE__)
#define _DARWIN_C_SOURCE
#endif
#define _XOPEN_SOURCE 700
#include <errno.h>
#include <fcntl.h>
#include <ftw.h>
#include <limits.h>
#include <signal.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

struct result { int status; char output[32768]; };
static volatile sig_atomic_t interrupted;
static void note_interrupt(int signal) { (void)signal; interrupted = 1; }
static char found_helper[PATH_MAX];

static int helper_visit(const char *path, const struct stat *st, int type,
                        struct FTW *ftw)
{
    (void)st; (void)ftw;
    const char *base = strrchr(path, '/');
    if (type == FTW_F && base && !strcmp(base + 1, "vendor-lock")) {
        if (snprintf(found_helper, sizeof found_helper, "%s", path) >=
            (int)sizeof found_helper) return -1;
        return 1;
    }
    return 0;
}

static int remove_visit(const char *path, const struct stat *st, int type,
                        struct FTW *ftw)
{
    (void)st; (void)ftw;
    if (type == FTW_DP || type == FTW_D) return rmdir(path);
    return unlink(path);
}

static bool remove_tree(const char *path)
{
    if (!path || !*path) return true;
    if (nftw(path, remove_visit, 16, FTW_DEPTH | FTW_PHYS) == 0) return true;
    return errno == ENOENT;
}

static bool failed(const struct result *result)
{
    return WIFEXITED(result->status) && WEXITSTATUS(result->status) != 0;
}

static bool drain(int fd, struct result *result)
{
    size_t used = 0;
    bool overflow = false, error = false;
    for (;;) {
        char discard[4096];
        void *destination = overflow ? (void *)discard : (void *)(result->output + used);
        size_t capacity = overflow ? sizeof discard : sizeof result->output - 1 - used;
        ssize_t n = read(fd, destination, capacity);
        if (n > 0) {
            if (!overflow) used += (size_t)n;
            if (used == sizeof result->output - 1) overflow = true;
            continue;
        }
        if (n < 0 && errno == EINTR) continue;
        if (n < 0) error = true;
        break;
    }
    (void)close(fd);
    result->output[used] = '\0';
    return !overflow && !error;
}

static bool write_file(const char *path, const char *text)
{
    FILE *f = fopen(path, "w");
    if (!f) return false;
    bool ok = fputs(text, f) >= 0;
    if (fclose(f) != 0) ok = false;
    if (chmod(path, 0755) != 0) ok = false;
    return ok;
}

static bool copy_file(const char *source, const char *destination)
{
    char buf[4096];
    FILE *in = fopen(source, "rb");
    if (!in) return false;
    FILE *out = fopen(destination, "wb");
    if (!out) { (void)fclose(in); return false; }
    bool ok = true;
    for (;;) {
        size_t n = fread(buf, 1, sizeof buf, in);
        if (n && fwrite(buf, 1, n, out) != n) { ok = false; break; }
        if (n < sizeof buf) {
            if (ferror(in)) ok = false;
            break;
        }
    }
    if (fclose(in) != 0) ok = false;
    if (fclose(out) != 0) ok = false;
    if (chmod(destination, 0755) != 0) ok = false;
    return ok;
}

static bool path_join(char *out, size_t size, const char *root, const char *name)
{
    int n = snprintf(out, size, "%s/%s", root, name);
    return n > 0 && n < (int)size;
}

static bool run_command(char *const argv[])
{
    pid_t child = fork();
    if (child == 0) { execvp(argv[0], argv); _exit(127); }
    if (child < 0) return false;
    int status = 0;
    pid_t got;
    do { got = waitpid(child, &status, 0); } while (got < 0 && errno == EINTR);
    return got == child && WIFEXITED(status) && WEXITSTATUS(status) == 0;
}

static bool isolate_worker_env(const char *root)
{
    char trace[PATH_MAX], cache[PATH_MAX];
    if (!path_join(trace, sizeof trace, root, "vendor-key.trace") ||
        !path_join(cache, sizeof cache, root, "vendor-archive-cache"))
        return false;
    if (mkdir(cache, 0700) != 0 && errno != EEXIST) return false;
    return setenv("VENDOR_LOCK_KEY_TRACE", trace, 1) == 0 &&
           setenv("VENDOR_ARCHIVE_CACHE", cache, 1) == 0;
}

struct build_opts {
    const char *root;
    const char *cwd;
    const char *script;
    const char *cc;
    const char *path;
    const char *home;
    const char *ar;
    const char *hostcc;
    const char *held;
    const char *key;
    const char *lockdir;
    const char *target;
    const char *ndk;
    const char *archive;
    bool provenance;
};

static bool set_opt_env(const char *name, const char *val)
{
    return !val || setenv(name, val, 1) == 0;
}

static bool apply_vendor_env(const struct build_opts *o)
{
    const struct { const char *name; const char *value; } pairs[] = {
        {"HOME", o->home}, {"PATH", o->path}, {"VENDOR_CC", o->cc},
        {"VENDOR_AR", o->ar}, {"HOSTCC", o->hostcc}, {"VENDOR_LOCK_HELD", o->held},
        {"VENDOR_LOCK_HELPER_KEY", o->key}, {"VENDOR_LOCK_DIR", o->lockdir},
        {"VENDOR_TARGET", o->target}, {"ANDROID_NDK_ROOT", o->ndk}
    };
    if (!isolate_worker_env(o->root) || setenv("ZCL_VENDOR_OFFLINE", "1", 1) != 0)
        return false;
    for (size_t i = 0; i < sizeof pairs / sizeof pairs[0]; ++i) {
        if (!set_opt_env(pairs[i].name, pairs[i].value)) return false;
    }
    return true;
}

static void run_vendor_child(const struct build_opts *o, int read_fd, int write_fd)
{
    (void)close(read_fd);
    const char *cwd = o->cwd ? o->cwd : o->root;
    const char *script = o->script ? o->script : "tools/scripts/build_vendor.sh";
    if (chdir(cwd) != 0 || dup2(write_fd, STDOUT_FILENO) < 0 ||
        dup2(write_fd, STDERR_FILENO) < 0) _exit(126);
    (void)close(write_fd);
    if (!apply_vendor_env(o)) _exit(125);
    if (o->provenance)
        execl(script, script, "--check-provenance", o->archive, (char *)NULL);
    else
        execl(script, script, o->archive, (char *)NULL);
    _exit(127);
}

static bool run_vendor(const struct build_opts *o, struct result *result)
{
    int fds[2];
    if (pipe(fds) != 0) return false;
    pid_t child = fork();
    if (child == 0) run_vendor_child(o, fds[0], fds[1]);
    (void)close(fds[1]);
    if (child < 0) { (void)close(fds[0]); return false; }
    bool drained = drain(fds[0], result);
    pid_t got;
    do { got = waitpid(child, &result->status, 0); } while (got < 0 && errno == EINTR);
    return drained && got == child;
}

static bool path_log(const char *root, char *invoked, size_t invoked_size,
                     char *path, size_t path_size)
{
    char filename[PATH_MAX];
    if (!path_join(filename, sizeof filename, root, "path-cc.log")) return false;
    FILE *f = fopen(filename, "r");
    if (!f) return false;
    bool ok = fgets(invoked, (int)invoked_size, f) && fgets(path, (int)path_size, f);
    if (fclose(f) != 0) ok = false;
    if (!ok) return false;
    invoked[strcspn(invoked, "\n")] = '\0';
    path[strcspn(path, "\n")] = '\0';
    return true;
}

static bool path_starts(const char *path, const char *directory)
{
    size_t n = strlen(directory);
    return !strncmp(path, directory, n) && (path[n] == ':' || path[n] == '\0');
}

static bool path_under(const char *path, const char *directory)
{
    size_t n = strlen(directory);
    return !strncmp(path, directory, n) && (path[n] == '/' || path[n] == '\0');
}

static bool probe(const char *root, const char *cc, const char *path, const char *home,
                  const char *ar, const char *expected_cc, const char *expected_dir)
{
    char logfile[PATH_MAX];
    if (!path_join(logfile, sizeof logfile, root, "path-cc.log")) return false;
    (void)unlink(logfile);
    struct build_opts o = {
        .root = root, .cc = cc, .path = path, .home = home,
        .ar = ar, .archive = "libz.a", .provenance = true
    };
    struct result result = {0};
    if (!run_vendor(&o, &result) || !failed(&result)) return false;
    char invoked[256], received[4096];
    if (!path_log(root, invoked, sizeof invoked, received, sizeof received)) {
        fprintf(stderr, "compiler fixture was not invoked: %s\n", result.output);
        return false;
    }
    if (!strcmp(invoked, expected_cc) &&
        path_starts(received, expected_dir)) return true;
    fprintf(stderr, "compiler mismatch: invoked=[%s] expected=[%s] PATH=[%s] expected_dir=[%s]\n",
            invoked, expected_cc, received, expected_dir);
    return false;
}

struct compiler_fixture {
    char tools[PATH_MAX], path_cc[PATH_MAX], ar[128], paths[PATH_MAX + 64];
    char home_path[PATH_MAX];
};

static bool compiler_fixture_setup(const char *root, const char *machine,
                                   struct compiler_fixture *fixture)
{
    char log_cc[PATH_MAX], logfile[PATH_MAX], script[1024];
    if (!path_join(fixture->tools, sizeof fixture->tools, root, "tools") ||
        !path_join(fixture->path_cc, sizeof fixture->path_cc, root, "tools/path-cc") ||
        !path_join(log_cc, sizeof log_cc, root, "tools/native-cc") ||
        !path_join(logfile, sizeof logfile, root, "path-cc.log"))
        return false;
    int n = snprintf(script, sizeof script,
        "#!/bin/sh\nprintf '%%s\\n' \"$VENDOR_CC\" \"$PATH\" > '%s'\nexec '%s' \"$@\"\n",
        logfile, log_cc);
    if (n <= 0 || n >= (int)sizeof script || !write_file(fixture->path_cc, script))
        return false;
    if (!path_join(fixture->home_path, sizeof fixture->home_path, root, "fixture-home") ||
        mkdir(fixture->home_path, 0700) != 0)
        return false;
    return snprintf(fixture->ar, sizeof fixture->ar, "%s-ar", machine) < (int)sizeof fixture->ar &&
           snprintf(fixture->paths, sizeof fixture->paths, "%s/bin:/usr/bin:/bin", root) <
               (int)sizeof fixture->paths;
}

static bool path_compiler_case(const char *root, const char *machine)
{
    struct compiler_fixture fixture;
    if (!compiler_fixture_setup(root, machine, &fixture)) return false;
    return probe(root, fixture.path_cc, fixture.paths, fixture.home_path, fixture.ar,
                 "path-cc", fixture.tools);
}

static bool external_home_case(const char *root, const char *machine, const char *outside)
{
    struct compiler_fixture fixture;
    char out_home[PATH_MAX], out_home_bin[PATH_MAX], home_cc[PATH_MAX];
    if (!compiler_fixture_setup(root, machine, &fixture)) return false;
    if (!path_join(out_home, sizeof out_home, outside, "home") ||
        !path_join(out_home_bin, sizeof out_home_bin, out_home, "bin") ||
        !path_join(home_cc, sizeof home_cc, out_home_bin, "path-cc"))
        return false;
    if (mkdir(out_home, 0700) != 0 || mkdir(out_home_bin, 0700) != 0) {
        perror("mkdir");
        return false;
    }
    if (!copy_file(fixture.path_cc, home_cc)) return false;
    return probe(root, home_cc, fixture.paths, out_home, fixture.ar,
                 "path-cc", out_home_bin);
}

static bool external_bin_case(const char *root, const char *machine, const char *outside)
{
    struct compiler_fixture fixture;
    char out_bin[PATH_MAX], bin_cc[PATH_MAX], expected_bin[PATH_MAX];
    if (!compiler_fixture_setup(root, machine, &fixture)) return false;
    if (!path_join(out_bin, sizeof out_bin, outside, "bin") ||
        !path_join(bin_cc, sizeof bin_cc, out_bin, "path-cc") ||
        !path_join(expected_bin, sizeof expected_bin, root, "bin"))
        return false;
    if (mkdir(out_bin, 0700) != 0) { perror("mkdir"); return false; }
    if (!copy_file(fixture.path_cc, bin_cc)) return false;
    return probe(root, bin_cc, fixture.paths, fixture.home_path, fixture.ar,
                 bin_cc, expected_bin);
}

static bool write_machine_cc(const char *dst, const char *machine, const char *native)
{
    char script[1024];
    int n = snprintf(script, sizeof script,
        "#!/bin/sh\ncase \"${1:-}\" in -dumpmachine) printf '%s\\n'; exit 0;; esac\n"
        "exec '%s' \"$@\"\n", machine, native);
    return n > 0 && n < (int)sizeof script && write_file(dst, script);
}

static bool clang_machine_case(const char *root, const char *host_machine,
                               const char *clang_machine, const char *expected)
{
    char tools[PATH_MAX], bins[PATH_MAX], cc[PATH_MAX], clang[PATH_MAX];
    char ar[PATH_MAX], native[PATH_MAX], path[PATH_MAX * 2 + 32];
    const char *home = getenv("HOME");
    if (!home || !path_join(tools, sizeof tools, root, "tools") ||
        !path_join(bins, sizeof bins, root, "bin") ||
        !path_join(cc, sizeof cc, root, "tools/cc") ||
        !path_join(clang, sizeof clang, root, "tools/native-clang") ||
        !path_join(ar, sizeof ar, root, "bin/llvm-ar") ||
        !path_join(native, sizeof native, root, "tools/native-cc"))
        return false;
    if (!write_machine_cc(cc, host_machine, native) ||
        !write_machine_cc(clang, clang_machine, native) ||
        !write_file(ar, "#!/bin/sh\nexit 0\n"))
        return false;
    if (snprintf(path, sizeof path, "%s:%s:/usr/bin:/bin", tools, bins) >= (int)sizeof path)
        return false;
    struct build_opts o = {
        .root = root, .cc = clang, .path = path, .home = home,
        .ar = "llvm-ar", .archive = "libtor_stub.a", .provenance = false
    };
    struct result result = {0};
    if (!run_vendor(&o, &result) || !failed(&result)) return false;
    if (!strstr(result.output, expected)) {
        fprintf(stderr, "clang machine mismatch (%s vs %s): expected [%s], got: %s\n",
                host_machine, clang_machine, expected, result.output);
        return false;
    }
    return true;
}

static bool expect_lock(const char *root, const char *hostcc, const char *held,
                        const char *key, const char *lockdir, const char *expected)
{
    struct build_opts o = {
        .root = root, .hostcc = hostcc, .held = held, .key = key,
        .lockdir = lockdir, .archive = "libz.a", .provenance = false
    };
    struct result result = {0};
    if (!run_vendor(&o, &result) || !failed(&result)) return false;
    if (!strstr(result.output, expected)) {
        fprintf(stderr, "vendor lock expected [%s], got: %s\n", expected, result.output);
        return false;
    }
    return true;
}

static bool elsewhere_root_cc_case(const char *root)
{
    char elsewhere[PATH_MAX], tools[PATH_MAX], bad_cc[PATH_MAX], script[PATH_MAX];
    if (!path_join(elsewhere, sizeof elsewhere, root, "elsewhere") ||
        !path_join(tools, sizeof tools, elsewhere, "tools") ||
        !path_join(bad_cc, sizeof bad_cc, tools, "native-cc") ||
        !path_join(script, sizeof script, root, "tools/scripts/build_vendor.sh"))
        return false;
    if (mkdir(elsewhere, 0700) != 0 || mkdir(tools, 0700) != 0 ||
        !write_file(bad_cc, "#!/bin/sh\nexit 97\n"))
        return false;
    struct build_opts o = {
        .root = root, .cwd = elsewhere, .script = script,
        .hostcc = "tools/native-cc", .archive = "libz.a", .provenance = false
    };
    struct result result = {0};
    if (!run_vendor(&o, &result) || !failed(&result)) return false;
    if (!strstr(result.output, "offline cache miss or checksum failure: zlib-1.3.1.tar.gz")) {
        fprintf(stderr, "bootstrap compiled with wrong relative executable: %s\n", result.output);
        return false;
    }
    return true;
}

static bool file_is_empty(const char *path)
{
    struct stat st;
    if (stat(path, &st) != 0) return errno == ENOENT;
    return st.st_size == 0;
}

static bool android_provenance_setup(const char *root, char ndk[PATH_MAX], char cc[PATH_MAX])
{
    char build_dir[PATH_MAX], cmake_dir[PATH_MAX], tc[PATH_MAX], ar[PATH_MAX];
    if (!path_join(ndk, PATH_MAX, root, "fake-ndk") ||
        !path_join(build_dir, sizeof build_dir, ndk, "build") ||
        !path_join(cmake_dir, sizeof cmake_dir, build_dir, "cmake") ||
        !path_join(tc, sizeof tc, cmake_dir, "android.toolchain.cmake") ||
        !path_join(cc, PATH_MAX, root, "bin/fake-android-cc") ||
        !path_join(ar, sizeof ar, root, "bin/llvm-ar"))
        return false;
    if (mkdir(ndk, 0700) != 0 || mkdir(build_dir, 0700) != 0 ||
        mkdir(cmake_dir, 0700) != 0)
        return false;
    return write_file(tc, "") &&
           write_file(ar, "#!/bin/sh\nexit 0\n") &&
           write_file(cc,
               "#!/bin/sh\ncase \"${1:-}\" in\n"
               "  -dumpmachine) printf '%s\\n' aarch64-linux-android24 ;;\n"
               "  --version) printf '%s\\n' 'fixture Android compiler' ;;\n"
               "  *) cat >/dev/null ;;\nesac\n");
}

static bool android_provenance_case(const char *root)
{
    char ndk[PATH_MAX], cc[PATH_MAX], trace[PATH_MAX], path[PATH_MAX * 2];
    const char *env_path = getenv("PATH");
    if (!env_path || !android_provenance_setup(root, ndk, cc) ||
        !path_join(trace, sizeof trace, root, "vendor-key.trace"))
        return false;
    if (snprintf(path, sizeof path, "%s/bin:%s", root, env_path) >= (int)sizeof path)
        return false;
    (void)unlink(trace);
    static const char *const archives[] = {
        "libsecp256k1.a", "libsecp256k1-darwin.a", "libsecp256k1-android.a"
    };
    for (size_t i = 0; i < 3; ++i) {
        bool is_android = (i == 2);
        if (is_android && !file_is_empty(trace)) {
            fprintf(stderr, "out-of-target provenance refusal derived a lock compiler identity\n");
            return false;
        }
        const char *expected = is_android ? "vendor provenance verification failed"
                                          : "archive is not required for this target";
        struct build_opts o = {
            .root = root, .cc = cc, .path = path, .ar = "llvm-ar",
            .target = "aarch64-linux-android24", .ndk = ndk,
            .archive = archives[i], .provenance = true
        };
        struct result result = {0};
        if (!run_vendor(&o, &result) || !failed(&result) || !strstr(result.output, expected)) {
            fprintf(stderr, "provenance refusal for %s expected [%s], got: %s\n",
                    archives[i], expected, result.output);
            return false;
        }
    }
    return true;
}

static bool c_only_compiler_case(const char *root)
{
    char native[PATH_MAX], c_only[PATH_MAX], script[2048];
    if (!path_join(native, sizeof native, root, "tools/native-cc") ||
        !path_join(c_only, sizeof c_only, root, "tools/c-only-cc"))
        return false;
    int n = snprintf(script, sizeof script,
        "#!/bin/sh\nprevious=\"\"\nfor argument in \"$@\"; do\n"
        "    if [ \"$previous\" = -x ] && [ \"$argument\" = c++ ]; then\n"
        "        printf 'cc: fatal error: cannot execute cc1plus\\n' >&2\n"
        "        exit 1\n"
        "    fi\n"
        "    previous=\"$argument\"\n"
        "done\n"
        "exec '%s' \"$@\"\n", native);
    return n > 0 && n < (int)sizeof script && write_file(c_only, script) &&
           expect_lock(root, "tools/c-only-cc", NULL, NULL, NULL,
                       "offline cache miss or checksum failure: zlib-1.3.1.tar.gz");
}

static bool bootstrap_identity_case(const char *root)
{
    char helper[PATH_MAX], cache[PATH_MAX], key_driver[PATH_MAX];
    if (!path_join(helper, sizeof helper, root, "build/bin/vendor-lock") ||
        !path_join(cache, sizeof cache, root, "helper-cache-before") ||
        !path_join(key_driver, sizeof key_driver, root, "tools/dev/build-epoch-key.sh"))
        return false;
    return run_command((char *[]){"cp", "-R", helper, cache, NULL}) &&
           write_file(key_driver, "#!/bin/sh\nexit 0\n") &&
           expect_lock(root, NULL, NULL, NULL, NULL, "vendor lock compiler identity invalid") &&
           run_command((char *[]){"diff", "-r", cache, helper, NULL});
}

static bool source_hash_case(const char *root, unsigned rc)
{
    char helper[PATH_MAX], cache[PATH_MAX], provenance[PATH_MAX];
    if (!path_join(helper, sizeof helper, root, "build/bin/vendor-lock") ||
        !path_join(cache, sizeof cache, root, "helper-cache-before") ||
        !path_join(provenance, sizeof provenance, root, "tools/scripts/vendor_provenance_lib.sh"))
        return false;
    if (!run_command((char *[]){"cp", "-R", helper, cache, NULL})) return false;
    FILE *f = fopen(provenance, "a");
    if (!f) return false;
    /* Let compiler and archiver identity hashing reach the lock bootstrap. */
    int n = fprintf(f,
        "\neval \"$(declare -f vp_sha256_file | sed '1s/vp_sha256_file/fixture_sha256_file/')\"\n"
        "vp_sha256_file() {\n"
        "    case \"$1\" in */tools/vendor_lock.c) return %u ;; esac\n"
        "    fixture_sha256_file \"$@\"\n"
        "}\n", rc);
    if (n < 0 || fclose(f) != 0) return false;
    return expect_lock(root, NULL, NULL, NULL, NULL, "vendor lock source hash") &&
           run_command((char *[]){"diff", "-r", cache, helper, NULL});
}

static bool legacy_helper_key(const char *helper_root, char key[65])
{
    found_helper[0] = '\0';
    if (nftw(helper_root, helper_visit, 16, FTW_PHYS) != 1 || !found_helper[0])
        return false;
    char helper_path[PATH_MAX];
    int n = snprintf(helper_path, sizeof helper_path, "%s", found_helper);
    if (n <= 0 || n >= (int)sizeof helper_path) return false;
    char *slash = strrchr(helper_path, '/');
    if (!slash) return false;
    *slash = '\0';
    char *name = strrchr(helper_path, '/');
    if (!name) return false;
    ++name;
    if (strlen(name) != 64 || strspn(name, "0123456789abcdef") != 64) return false;
    memcpy(key, name, 65);
    return true;
}

static bool unknown_legacy_lock_case(const char *root)
{
    char helper_root[PATH_MAX], unknown[PATH_MAX], key[65];
    if (!path_join(helper_root, sizeof helper_root, root, "build/bin/vendor-lock") ||
        !path_join(unknown, sizeof unknown, root, "unknown-legacy.lock") ||
        mkdir(unknown, 0700) != 0) return false;
    if (!legacy_helper_key(helper_root, key)) return false;
    if (!expect_lock(root, NULL, "1", key, unknown, "vendor_lock_legacy_directory_refused"))
        return false;
    struct stat st;
    return stat(unknown, &st) == 0 && S_ISDIR(st.st_mode);
}

static const char *external_tmpdir(void)
{
    const char *tmpdir = getenv("TMPDIR");
    const char *home_root = getenv("HOME");
    if (!tmpdir || !*tmpdir || (home_root && path_under(tmpdir, home_root))) {
#ifdef P_tmpdir
        tmpdir = P_tmpdir;
#else
        fputs("a platform temporary directory is required for the external compiler fixture\n",
              stderr);
        return NULL;
#endif
    }
    return tmpdir;
}

static bool clone_sandbox(const char *src_root, const char *dst_root)
{
    static const char *const dirs[] = {"bin", "build", "platform", "tools", "vendor"};
    char src[sizeof dirs / sizeof dirs[0]][PATH_MAX];
    char *argv[sizeof dirs / sizeof dirs[0] + 5];
    size_t n = 0;
    argv[n++] = "cp";
    argv[n++] = "-R";
    argv[n++] = "-P";
    for (size_t i = 0; i < sizeof dirs / sizeof dirs[0]; ++i) {
        if (!path_join(src[i], sizeof src[i], src_root, dirs[i])) return false;
        argv[n++] = src[i];
    }
    argv[n++] = (char *)dst_root;
    argv[n] = NULL;
    return run_command(argv);
}

enum worker_case {
    CASE_PATH_COMPILER = 0,
    CASE_EXTERNAL_HOME,
    CASE_EXTERNAL_BIN,
    CASE_NATIVE_MACHINE,
    CASE_REDHAT_NATIVE,
    CASE_REDHAT_CROSS,
    CASE_ELSEWHERE_ROOT_CC,
    CASE_ANDROID_PROVENANCE,
    CASE_C_ONLY,
    CASE_BOOTSTRAP_ID,
    CASE_SOURCE_HASH_FAIL,
    CASE_SOURCE_HASH_EMPTY,
    CASE_UNKNOWN_LEGACY,
    CASE_COUNT
};

static bool run_compiler_case(enum worker_case kind, const char *clone,
                              const char *machine, const char *outside)
{
    if (kind == CASE_PATH_COMPILER) return path_compiler_case(clone, machine);
    if (kind == CASE_EXTERNAL_HOME) return external_home_case(clone, machine, outside);
    if (kind == CASE_EXTERNAL_BIN)  return external_bin_case(clone, machine, outside);
    if (kind == CASE_NATIVE_MACHINE)
        return clang_machine_case(clone, "x86_64-linux-gnu", "x86_64-unknown-linux-gnu",
                                  "vendor/tor_stub.c missing (tracked source expected)");
    if (kind == CASE_REDHAT_NATIVE)
        return clang_machine_case(clone, "x86_64-redhat-linux", "x86_64-unknown-linux-gnu",
                                  "vendor/tor_stub.c missing (tracked source expected)");
    if (kind == CASE_REDHAT_CROSS)
        return clang_machine_case(clone, "x86_64-redhat-linux", "aarch64-unknown-linux-gnu",
                                  "llvm-ar cross exception requires Android");
    return false;
}

static bool run_extended_case(enum worker_case kind, const char *clone)
{
    if (kind == CASE_ELSEWHERE_ROOT_CC)  return elsewhere_root_cc_case(clone);
    if (kind == CASE_ANDROID_PROVENANCE) return android_provenance_case(clone);
    if (kind == CASE_C_ONLY) {
        fprintf(stderr, "vendor extended: C-only compiler\n");
        return c_only_compiler_case(clone);
    }
    if (kind == CASE_BOOTSTRAP_ID) {
        fprintf(stderr, "vendor extended: bootstrap identity\n");
        return bootstrap_identity_case(clone);
    }
    if (kind == CASE_SOURCE_HASH_FAIL) {
        fprintf(stderr, "vendor extended: source hashes\n");
        return source_hash_case(clone, 1);
    }
    if (kind == CASE_SOURCE_HASH_EMPTY) return source_hash_case(clone, 0);
    if (kind == CASE_UNKNOWN_LEGACY) {
        fprintf(stderr, "vendor extended: unknown legacy lock\n");
        return unknown_legacy_lock_case(clone);
    }
    return false;
}

static bool run_worker_case(enum worker_case kind, const char *clone,
                            const char *machine, const char *outside)
{
    if (kind <= CASE_REDHAT_CROSS)
        return run_compiler_case(kind, clone, machine, outside);
    return run_extended_case(kind, clone);
}

struct worker_slot {
    pid_t pid;
    char clone[PATH_MAX];
    char log_path[PATH_MAX];
    int status;
    bool reaped;
};

static void run_worker_child(const struct worker_slot *slot, enum worker_case kind,
                             const char *src_root, const char *machine, const char *outside)
{
    if (setpgid(0, 0) != 0) _exit(126);
    (void)signal(SIGHUP, SIG_DFL);
    (void)signal(SIGINT, SIG_DFL);
    (void)signal(SIGTERM, SIG_DFL);
    int fd = open(slot->log_path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd >= 0) {
        (void)dup2(fd, STDERR_FILENO);
        (void)close(fd);
    }
    bool ok = clone_sandbox(src_root, slot->clone) &&
              run_worker_case(kind, slot->clone, machine, outside);
    fflush(stderr);
    _exit(ok ? 0 : 1);
}

static bool spawn_worker(struct worker_slot *slot, enum worker_case kind,
                         const char *src_root, const char *workers_root,
                         const char *outside_root, const char *machine)
{
    char case_name[32], outside[PATH_MAX];
    snprintf(case_name, sizeof case_name, "case-%d", (int)kind);
    if (!path_join(slot->clone, sizeof slot->clone, workers_root, case_name) ||
        !path_join(slot->log_path, sizeof slot->log_path, slot->clone, "worker.log") ||
        !path_join(outside, sizeof outside, outside_root, case_name))
        return false;
    if (mkdir(slot->clone, 0700) != 0) return false;
    if ((kind == CASE_EXTERNAL_HOME || kind == CASE_EXTERNAL_BIN) &&
        mkdir(outside, 0700) != 0)
        return false;
    pid_t pid = fork();
    if (pid < 0) return false;
    if (pid == 0) run_worker_child(slot, kind, src_root, machine, outside);
    if (setpgid(pid, pid) != 0 && errno != EACCES && errno != ESRCH) {
        (void)kill(pid, SIGKILL);
        int st = 0;
        while (waitpid(pid, &st, 0) < 0 && errno == EINTR) {}
        return false;
    }
    slot->pid = pid;
    return true;
}

static bool any_group_alive(struct worker_slot slots[CASE_COUNT], size_t count)
{
    bool alive = false;
    for (size_t i = 0; i < count; ++i) {
        if (slots[i].pid <= 0) continue;
        if (!slots[i].reaped) {
            pid_t got = waitpid(slots[i].pid, &slots[i].status, WNOHANG);
            if (got == slots[i].pid) slots[i].reaped = true;
        }
        if (kill(-slots[i].pid, 0) == 0 || errno == EPERM) alive = true;
    }
    return alive;
}

static void signal_worker_groups(struct worker_slot slots[CASE_COUNT], size_t count, int sig)
{
    for (size_t i = 0; i < count; ++i) {
        if (slots[i].pid > 0) (void)kill(-slots[i].pid, sig);
    }
}

static bool wait_groups_gone(struct worker_slot slots[CASE_COUNT], size_t count,
                             unsigned ticks)
{
    struct timespec pause = { .tv_sec = 0, .tv_nsec = 10000000L };
    for (unsigned t = 0; t < ticks; ++t) {
        if (!any_group_alive(slots, count)) return true;
        (void)nanosleep(&pause, NULL);
    }
    return !any_group_alive(slots, count);
}

static bool terminate_worker_groups(struct worker_slot slots[CASE_COUNT], size_t count)
{
    if (!any_group_alive(slots, count)) return true;
    signal_worker_groups(slots, count, SIGTERM);
    if (!wait_groups_gone(slots, count, 50)) {
        signal_worker_groups(slots, count, SIGKILL);
        if (!wait_groups_gone(slots, count, 50)) return false;
    }
    return true;
}

static void flush_worker_log(const char *path)
{
    FILE *f = fopen(path, "r");
    if (!f) return;
    char buf[4096];
    size_t n;
    while ((n = fread(buf, 1, sizeof buf, f)) > 0)
        (void)fwrite(buf, 1, n, stderr);
    (void)fclose(f);
}

static bool reap_workers(struct worker_slot slots[CASE_COUNT], size_t count)
{
    bool all_ok = true;
    for (size_t i = 0; i < count; ++i) {
        if (slots[i].pid <= 0) continue;
        while (!slots[i].reaped) {
            if (interrupted) (void)terminate_worker_groups(slots, count);
            pid_t got = waitpid(slots[i].pid, &slots[i].status, 0);
            if (got == slots[i].pid) {
                slots[i].reaped = true;
            } else if (got < 0 && errno != EINTR) {
                slots[i].reaped = true;
                all_ok = false;
            }
        }
        flush_worker_log(slots[i].log_path);
        if (!WIFEXITED(slots[i].status) || WEXITSTATUS(slots[i].status) != 0)
            all_ok = false;
    }
    return all_ok && !interrupted;
}

static bool create_worker_dirs(const char *root, char outside_root[PATH_MAX],
                               char workers_root[PATH_MAX])
{
    const char *tmpdir = external_tmpdir();
    char physical_tmpdir[PATH_MAX];
    if (!tmpdir || !realpath(tmpdir, physical_tmpdir)) return false;
    if (snprintf(outside_root, PATH_MAX, "%s/zcl-vendor-outside.XXXXXX",
                 physical_tmpdir) >= PATH_MAX ||
        snprintf(workers_root, PATH_MAX, "%s/compiler-workers.XXXXXX",
                 root) >= PATH_MAX)
        return false;
    if (!mkdtemp(outside_root)) { perror("mkdtemp"); return false; }
    if (!mkdtemp(workers_root)) {
        perror("mkdtemp");
        (void)remove_tree(outside_root);
        return false;
    }
    return true;
}

static bool run_all_cases_parallel(const char *root, const char *machine)
{
    char outside_root[PATH_MAX], workers_root[PATH_MAX];
    if (!create_worker_dirs(root, outside_root, workers_root)) return false;
    struct worker_slot slots[CASE_COUNT] = {0};
    size_t spawned = 0;
    bool spawn_ok = true;
    for (size_t i = 0; i < CASE_COUNT; ++i) {
        if (interrupted || !spawn_worker(&slots[i], (enum worker_case)i, root,
                                         workers_root, outside_root, machine)) {
            spawn_ok = false;
            break;
        }
        spawned = i + 1;
    }
    bool groups_gone = spawn_ok ? true : terminate_worker_groups(slots, spawned);
    bool reaped_ok = reap_workers(slots, spawned);
    if (!terminate_worker_groups(slots, spawned)) groups_gone = false;
    bool clean_ok = false;
    if (groups_gone) {
        clean_ok = remove_tree(workers_root);
        if (!remove_tree(outside_root)) clean_ok = false;
    }
    return spawn_ok && reaped_ok && groups_gone && clean_ok;
}
#endif

int main(int argc, char **argv)
{
#if defined(_WIN32)
    (void)argc;
    (void)argv;
    fputs("vendor_compiler_selftest: requires POSIX process groups and waitpid\n", stderr);
    return 2;
#else
    if (argc != 3) {
        fprintf(stderr, "usage: vendor_compiler_selftest SANDBOX FIXTURE_MACHINE\n"
                        "Provide the isolated fixture directory and the compiler fixture's machine name.\n");
        return 2;
    }
    if (signal(SIGHUP, note_interrupt) == SIG_ERR ||
        signal(SIGINT, note_interrupt) == SIG_ERR ||
        signal(SIGTERM, note_interrupt) == SIG_ERR)
        return 1;
    if (!run_all_cases_parallel(argv[1], argv[2])) return 1;
    puts("vendor_compiler_selftest: PASS");
    return 0;
#endif
}
