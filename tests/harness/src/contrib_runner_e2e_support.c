/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: temp git fixture for the volunteer runner end-to-end cases. */
#include "contrib_runner_e2e.h"
#include "command/native_contrib_probe.h"
#include "base/hex.h"
#include "sha3/sha3.h"
#include "test/test_core.h"

#if !defined(_WIN32)

int cr_join(char *out, size_t cap, const char *a, const char *b)
{
    int n = snprintf(out, cap, "%s/%s", a, b);
    if (n < 0 || (size_t)n >= cap) return -1;
    return 0;
}

static int is_dot(const char *name)
{
    if (name[0] != '.') return 0;
    if (name[1] == '\0') return 1;
    return name[1] == '.' && name[2] == '\0';
}

static int git_rc(const char *git, char *const av[])
{
    struct zcl_contrib_capture cap;
    int rc = zcl_contrib_spawn_capture(git, av, NULL, 30000, &cap);
    if (rc != 0 || !cap.spawned || cap.timed_out || cap.exit_code != 0)
        return -1;
    return 0;
}

static int git_text(const char *git, char *const av[], char *out, size_t cap)
{
    struct zcl_contrib_capture c;
    size_t n;
    int rc = zcl_contrib_spawn_capture(git, av, NULL, 30000, &c);
    if (rc != 0 || !c.spawned || c.timed_out || c.exit_code != 0) return -1;
    n = c.out_len;
    while (n > 0 && (c.out_buf[n - 1] == '\n' || c.out_buf[n - 1] == '\r'))
        n--;
    if (n + 1 > cap) return -1;
    memcpy(out, c.out_buf, n);
    out[n] = '\0';
    return 0;
}

static int put_file(const char *path, const char *body)
{
    FILE *f = fopen(path, "w");
    if (!f) return -1;
    if (fputs(body, f) < 0) {
        fclose(f);
        return -1;
    }
    return fclose(f) == 0 ? 0 : -1;
}

int cr_write_exec(const char *path, const char *body)
{
    if (put_file(path, body) != 0) return -1;
    return chmod(path, 0755) == 0 ? 0 : -1;
}

static int commit_file(const struct cr_fix *f, const char *rel)
{
    char *av[16];
    av[0] = (char *)f->git;
    av[1] = "-C";
    av[2] = (char *)f->repo;
    av[3] = "-c";
    av[4] = "user.name=z23-test";
    av[5] = "-c";
    av[6] = "user.email=test@z23.local";
    av[7] = "-c";
    av[8] = "commit.gpgsign=false";
    av[9] = "add";
    av[10] = "--";
    av[11] = (char *)rel;
    av[12] = NULL;
    if (git_rc(f->git, av) != 0) return -1;
    av[9] = "commit";
    av[10] = "-m";
    av[11] = "base";
    av[12] = NULL;
    return git_rc(f->git, av);
}

static int ensure_parent(const char *repo, const char *rel)
{
    char dir[PATH_MAX];
    const char *slash = strrchr(rel, '/');
    int n;
    if (!slash) return 0;
    n = snprintf(dir, sizeof dir, "%s/%.*s", repo, (int)(slash - rel), rel);
    if (n < 0 || (size_t)n >= sizeof dir) return -1;
    if (mkdir(dir, 0700) != 0) return -1;
    return 0;
}

static int rev_parse(struct cr_fix *f)
{
    char *av[6];
    av[0] = f->git;
    av[1] = "-C";
    av[2] = f->repo;
    av[3] = "rev-parse";
    av[4] = "HEAD";
    av[5] = NULL;
    if (git_text(f->git, av, f->sha, sizeof f->sha) != 0) return -1;
    return strlen(f->sha) == 40 ? 0 : -1;
}

int cr_init(struct cr_fix *f, const char *rel, const char *body)
{
    char path[PATH_MAX];
    char *av[6];
    if (cr_join(f->repo, sizeof f->repo, f->root, "repo") != 0) return -1;
    if (cr_join(f->scratch, sizeof f->scratch, f->root, "scratch") != 0) return -1;
    if (cr_join(f->bundle, sizeof f->bundle, f->root, "out.bundle") != 0) return -1;
    if (mkdir(f->scratch, 0700) != 0) return -1;
    av[0] = f->git;
    av[1] = "init";
    av[2] = "-q";
    av[3] = f->repo;
    av[4] = NULL;
    if (git_rc(f->git, av) != 0) return -1;
    if (ensure_parent(f->repo, rel) != 0) return -1;
    if (cr_join(path, sizeof path, f->repo, rel) != 0) return -1;
    if (put_file(path, body) != 0) return -1;
    if (commit_file(f, rel) != 0) return -1;
    return rev_parse(f);
}

int cr_open(struct cr_fix *f, const char *tag)
{
    memset(f, 0, sizeof *f);
    if (!test_mkdtemp(f->root, sizeof f->root, tag)) return -1;
    f->live = 1;
    if (zcl_contrib_probe_resolve("git", NULL, NULL, f->git, sizeof f->git) !=
        ZCL_CONTRIB_RESOLVE_OK)
        return -1;
    return 0;
}

void cr_hex_fill(char *d, int n, char c)
{
    memset(d, c, (size_t)n);
    d[n] = '\0';
}

void cr_fill_pol(struct zcl_contrib_worker_policy *p, const char *glob)
{
    memset(p, 0, sizeof *p);
    cr_hex_fill(p->pinned_maintainers[0], 64, 'a');
    p->pinned_count = 1;
    p->allowed_areas[0] = ZCL_CONTRIB_AREA_CLI_UX;
    p->allowed_area_count = 1;
    snprintf(p->allowed_path_globs[0], sizeof p->allowed_path_globs[0], "%s",
             glob);
    p->allowed_glob_count = 1;
    p->execution_mode = ZCL_CONTRIB_EXEC_FULL_LOCAL;
    p->max_est_tokens_per_job = 100000;
    p->max_walltime_s = 3600;
    p->daily_jobs_max = 4;
    snprintf(p->handle, sizeof p->handle, "slice6b");
}

void cr_fill_job(struct zcl_contrib_job *j, const char *sha, const char *path,
                 const char *focus)
{
    memset(j, 0, sizeof *j);
    snprintf(j->card_id, sizeof j->card_id, "card-slice-6b");
    j->area = ZCL_CONTRIB_AREA_CLI_UX;
    j->difficulty = ZCL_CONTRIB_DIFF_S;
    snprintf(j->base_commit, sizeof j->base_commit, "%s", sha);
    snprintf(j->owned_paths[0], sizeof j->owned_paths[0], "%s", path);
    j->owned_path_count = 1;
    snprintf(j->test_group, sizeof j->test_group, "runner_case");
    j->offload_ok = true;
    j->lease_ttl_s = 3600;
    j->max_attempts = 2;
    j->est_tokens = 200;
    snprintf(j->summary, sizeof j->summary, "slice 6b owned edit");
    snprintf(j->focus_ranges[0], sizeof j->focus_ranges[0], "%s", focus);
    j->focus_count = 1;
}

void cr_fill_req(struct zcl_contrib_run_request *r, const struct cr_fix *f,
                 const struct zcl_contrib_worker_policy *p,
                 const struct zcl_contrib_job *j, const char *pub,
                 const char *bundle)
{
    memset(r, 0, sizeof *r);
    r->repo_root = f->repo;
    r->scratch_parent = f->scratch;
    r->maintainer_pubkey = pub;
    r->policy = p;
    r->job = j;
    r->driver_id = "grok";
    r->driver_bin = f->driver;
    r->model_opt = "";
    r->timeout_ms = 20000;
    r->max_local_attempts = 2;
    r->remaining_ttl_s = 600;
    r->bundle_out_path = bundle;
}

static int entry_count(const char *path)
{
    DIR *d = opendir(path);
    struct dirent *de;
    int n = 0;
    if (!d) return -1;
    while ((de = readdir(d)) != NULL) {
        if (!is_dot(de->d_name)) n++;
    }
    closedir(d);
    return n;
}

static int wt_clean(const struct cr_fix *f)
{
    char *av[7];
    struct zcl_contrib_capture cap;
    const char *p;
    int n = 0;
    int rc;
    av[0] = (char *)f->git;
    av[1] = "-C";
    av[2] = (char *)f->repo;
    av[3] = "worktree";
    av[4] = "list";
    av[5] = "--porcelain";
    av[6] = NULL;
    rc = zcl_contrib_spawn_capture(f->git, av, NULL, 30000, &cap);
    if (rc != 0 || !cap.spawned || cap.timed_out || cap.exit_code != 0)
        return 0;
    if (strstr(cap.out_buf, "z23cr") != NULL) return 0;
    p = cap.out_buf;
    while (*p) {
        if (strncmp(p, "worktree ", 9) == 0) n++;
        p = strchr(p, '\n');
        if (!p) break;
        p++;
    }
    return n == 1 && entry_count(f->scratch) == 0;
}

static int mode_is(const char *path, unsigned want)
{
    struct stat st;
    if (stat(path, &st) != 0) return 0;
    return ((unsigned)st.st_mode & 0777u) == want;
}

static int hex64(const char *s)
{
    size_t i;
    if (!s) return 0;
    for (i = 0; i < 64; i++) {
        char c = s[i];
        if (c < '0' || (c > '9' && c < 'a') || c > 'f') return 0;
    }
    return s[64] == '\0';
}

static int same_sha3(const char *path, const char *hex, size_t *nbytes)
{
    FILE *f = fopen(path, "rb");
    struct sha3_256_ctx ctx;
    unsigned char buf[4096];
    unsigned char dig[SHA3_256_OUTPUT_SIZE];
    char out[65];
    size_t total = 0;
    if (!f) return 0;
    sha3_256_init(&ctx);
    for (;;) {
        size_t r = fread(buf, 1, sizeof buf, f);
        if (r) {
            sha3_256_write(&ctx, buf, r);
            total += r;
        }
        if (r < sizeof buf) break;
    }
    if (ferror(f) || fclose(f) != 0) return 0;
    sha3_256_finalize(&ctx, dig);
    zcl_hex_encode(dig, sizeof dig, out);
    if (nbytes) *nbytes = total;
    return strcmp(out, hex) == 0 && total > 0 && total <= 256u * 1024u;
}

static int rm_tree(const char *path, int depth)
{
    struct stat st;
    DIR *d;
    struct dirent *de;
    if (depth > 8) return -1;
    if (lstat(path, &st) != 0) return 0;
    if (!S_ISDIR(st.st_mode)) return unlink(path) == 0 ? 0 : -1;
    d = opendir(path);
    if (!d) return -1;
    while ((de = readdir(d)) != NULL) {
        char child[PATH_MAX];
        int n;
        if (is_dot(de->d_name)) continue;
        n = snprintf(child, sizeof child, "%s/%s", path, de->d_name);
        if (n < 0 || (size_t)n >= sizeof child ||
            rm_tree(child, depth + 1) != 0) {
            closedir(d);
            return -1;
        }
    }
    closedir(d);
    return rmdir(path) == 0 ? 0 : -1;
}

void cr_drop(struct cr_fix *f)
{
    if (!f || !f->live) return;
    (void)rm_tree(f->root, 0);
    f->live = 0;
}

int cr_write_repair(const char *bin, const char *proof)
{
    char body[1600];
    int n = snprintf(body, sizeof body,
                     "#!/bin/sh\n"
                     "cwd=\n"
                     "brief=\n"
                     "while [ $# -gt 0 ]; do\n"
                     "  if [ \"$1\" = \"--cwd\" ]; then cwd=$2; shift 2;\n"
                     "  elif [ \"$1\" = \"--brief\" ]; then brief=$2; shift 2;\n"
                     "  else shift; fi\n"
                     "done\n"
                     "if grep -q TAUTOLOGICAL_ASSERT_FORBIDDEN \"$brief\"; then\n"
                     "  cp \"$brief\" \"%s\"\n"
                     "  printf 'int pad_ok(void) { return 2; }\\n' > "
                     "\"$cwd/tests/pad.c\"\n"
                     "else\n"
                     "  printf 'int pad_ok(void) { return 1; }\\nASSERT(1);\\n' > "
                     "\"$cwd/tests/pad.c\"\n"
                     "fi\n",
                     proof);
    if (n < 0 || (size_t)n >= sizeof body) return -1;
    return cr_write_exec(bin, body);
}

static int line_after(const char *text, const char *key)
{
    const char *p = strstr(text, key);
    int v = 0;
    if (!p) return -1;
    p += strlen(key);
    if (*p < '0' || *p > '9') return -1;
    while (*p >= '0' && *p <= '9') {
        v = v * 10 + (*p - '0');
        p++;
    }
    return v;
}

static int read_proof(const char *path, char *text, size_t cap)
{
    FILE *fp = fopen(path, "r");
    size_t n;
    if (!fp) return -1;
    n = fread(text, 1, cap - 1, fp);
    if (fclose(fp) != 0) return -1;
    text[n] = '\0';
    return n > 0 ? 0 : -1;
}

int cr_tree_ok(const struct cr_fix *f)
{
    return wt_clean(f);
}

int cr_happy_ok(const struct zcl_contrib_run_result *out, const struct cr_fix *f)
{
    size_t nbytes = 0;
    if (out->attempts_used != 1 || out->preflight_repaired) return 0;
    if (!hex64(out->diff_sha256) || out->diff_bytes == 0) return 0;
    if (!mode_is(f->bundle, 0600)) return 0;
    if (!same_sha3(f->bundle, out->bundle_sha256, &nbytes)) return 0;
    if (nbytes != out->bundle_bytes) return 0;
    return cr_tree_ok(f);
}

static int proof_names_repair(const char *text)
{
    if (!strstr(text, "TAUTOLOGICAL_ASSERT_FORBIDDEN")) return 0;
    if (!strstr(text, "tests/pad.c")) return 0;
    return line_after(text, "offending_line: ") > 0;
}

int cr_repair_ok(const struct zcl_contrib_run_result *out, const struct cr_fix *f,
                 const char *proof)
{
    char text[8192];
    if (out->attempts_used != 2 || !out->preflight_repaired) return 0;
    if (!hex64(out->diff_sha256)) return 0;
    if (read_proof(proof, text, sizeof text) != 0) return 0;
    if (!proof_names_repair(text)) return 0;
    return cr_tree_ok(f);
}

#endif
