/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * Shared declarations for the check-windows-cross-syntax gate port
 * (gate_windows_cross_syntax.c, gate_windows_cross_syntax_cache.c,
 * gate_windows_cross_syntax_selftest.c). Ported from
 * tools/lint/check_windows_cross_syntax.sh (deleted); its helpers
 * gate_lib.sh and tu_result_cache.sh remain in the tree for other callers.
 */
#ifndef WCS_PRIV_H
#define WCS_PRIV_H

#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/types.h>
struct dirent;
struct stat;

enum {
    WCS_PATH = 1024,
    WCS_LINE = 4096,
    WCS_SRCLINE = 32768,
    WCS_TUS = 32768,
    WCS_FLAGS = 2560,
    WCS_FLAGLEN = 1100,
    WCS_ARGS = WCS_FLAGS + 64,
    WCS_SHA = 65,
    WCS_MAX_DEPS = 4096,
    WCS_DEPFILE_MAX = 4 * 1024 * 1024,
};

extern const char k_wcs_gate[];
extern char g_wcs_work[WCS_PATH];
extern char g_wcs_out[WCS_PATH];
extern char g_wcs_cc[WCS_PATH];
extern char g_wcs_flag[WCS_FLAGS][WCS_FLAGLEN];
extern int g_wcs_nflag;
int wcs_source_flags(const char *src, char **out);
char (*g_wcs_src_rows(void))[WCS_PATH];
#define g_wcs_src g_wcs_src_rows()
extern int g_wcs_nsrc;

/* subprocess helpers (fork + execvp, never a shell string) */
char *const *wcs_driver_argv(char *const argv[]);
int wcs_run_capture(const char *out_path, const char *err_path,
                    char *const argv[]);
int wcs_run_status(char *const argv[]);
int wcs_have_cmd(const char *name);
int wcs_copy(char *dst, size_t cap, const char *src);
int wcs_cmp_path(const void *a, const void *b);
int wcs_name_in(const char *name, const char *const *list);

/* artifact paths for one TU under an out dir */
int wcs_paths_for(const char *src, const char *out_dir, char *log,
                  size_t lcap, char *rc, size_t rcap);

/* classifier: writes CLEAN / SKIP_GENERATED / SKIP_OPENSSL /
 * SKIP_HEADERS / COMPILER_FAILURE / ERROR / INCONSISTENT_SUCCESS /
 * MISSING_RESULT into kind. rc is the string read from the .rc file
 * ("missing" when absent or non-numeric). */
int wcs_compile_kind(const char *log, const char *rc, char *kind,
                      size_t cap);

/* compile sweep (gate_windows_cross_syntax_sweep.c) */
int wcs_sweep(void);
int wcs_screen_file(const char *src);
int wcs_screen_source_valid(const char *src);
int wcs_screen_argv_selftest(void);
int wcs_log_shape(const char *path);
int wcs_reap_workers(const pid_t *pids, int count);
int wcs_worker_list_selftest(void);
int wcs_worker_status_test(void);
int wcs_worker_run(const char *misslist, int jobs, int *started_out);
int wcs_worker_empty_test(const char *base);
int wcs_worker_cap_test(const char *base);
int wcs_finish_src_list(const char *srclist);
int wcs_plan_order_test(const char *base);

/* changed-TU screen (gate_windows_cross_syntax_changed.c): collect the
 * .c members of the scan set whose files changed against a git base,
 * screen them through wcs_screen_file, and report the .h/.def fanout. */
int wcs_screen_changed(const char *base);
int wcs_changed_collect(const char *base, char t_list[][WCS_PATH],
                        int *n_out, int *nhdr_out);
int wcs_screen_changed_tus(char t_list[][WCS_PATH], int n, int *nscreened,
                           int *nfail);
int wcs_changed_header_note(FILE *out, int nhdr);
int wcs_flag_add(const char *s);
int wcs_build_include_flags(void);
int wcs_load_sources(void);

/* clang -Werror=vla / -Werror=alloca changed-TU screen
 * (gate_windows_cross_syntax_clang.c). */
int wcs_clang_changed_run(const char *base);
int wcs_clang_selftest(void);
int wcs_inc_scope_fixture(void);
int wcs_inc_dirent_test(const char *base);
int wcs_inc_walk(const char *dir);
int wcs_src_walk(const char *root);
int wcs_inc_order_test(const char *base);
int wcs_inc_entry_dir(const char *path, const struct dirent *de,
                      int (*probe)(const char *, struct stat *));
int wcs_lists_selftest(void);
extern const char k_wcs_baseline[];

/* sha256 + include layout digest + depfile parser + stat-verified sha memo
 * (gate_windows_cross_syntax_digest.c), per-TU result cache
 * (gate_windows_cross_syntax_cache.c) */
struct wcs_sha_memo_slot {
    char *path;
    char sha[WCS_SHA];
    dev_t dev;
    ino_t ino;
    off_t size;
    time_t mtime_sec;
    long mtime_nsec;
    unsigned char state; /* 0 = empty, 1 = hashed ok */
};

struct wcs_sha_memo {
    struct wcs_sha_memo_slot *slots;
    size_t cap;
    size_t len;
};

struct wcs_dep_list {
    char (*paths)[WCS_PATH];
    size_t count;
};

void wcs_sha_str(const char *d, size_t n, char out[WCS_SHA]);
int wcs_sha_file(const char *path, char out[WCS_SHA]);
int wcs_mkdirs_p(const char *path);
int wcs_include_layout_digest(const char *root, char out[WCS_SHA]);
int wcs_sha_memo_init(struct wcs_sha_memo *m, size_t initial_cap);
void wcs_sha_memo_free(struct wcs_sha_memo *m);
int wcs_sha_memo_get(struct wcs_sha_memo *m, const char *path,
                     char out[WCS_SHA]);
int wcs_depfile_parse(const char *depfile, struct wcs_dep_list *out);
bool wcs_rel_path_safe(const char *p);
int wcs_dep_canonicalize(const char *path, const char *root_real,
                         char *tag_out, char out[WCS_PATH]);
int wcs_dep_resolve(char tag, const char *path, const char *root_real,
                    char out[WCS_PATH]);
static inline void wcs_dep_list_free(struct wcs_dep_list *list)
{
    if (!list) return;
    free(list->paths);
    list->paths = NULL;
    list->count = 0;
}
int wcs_cache_setup(const char *gate, const char *script_path,
                    const char *cc, const char *flags_nul,
                    const char *scratch, const char *root,
                    const char *cachedir);
void wcs_cache_release(void);
void wcs_cache_worker_memo_begin(void);
void wcs_cache_worker_memo_end(void);
int wcs_cache_on(void);
const char *wcs_cache_off_reason(void);
int wcs_cache_plan(const char *src_list, const char *miss_list,
                   const char *out_dir, int flat);
int wcs_cache_compile(const char *log, const char *rcf, const char *cc,
                      char *const cargv[], const char *src);
int wcs_cache_entry_path(const char *src, const char *sha, char *out, size_t cap);
int wcs_cache_store_deps(const char *src, int rc, const char *log,
                         const char *depfile);
int wcs_cache_counts(int *h, int *m, int *s);
void wcs_cache_summary(void);

int wcs_mkdir_selftest(const char *base);

/* shared selftest helpers (gate_windows_cross_syntax_selftest.c) */
int wcs_sf_count_lines(const char *path);
int wcs_sf_flat_paths(const char *out_dir, const char *src, char *log,
                      size_t lcap, char *rc, size_t rcap);
int wcs_sf_read_flags_nul(const char *path, char **argv);
int wcs_sf_run_misses(const char *miss_list, const char *out_dir,
                      const char *cc, const char *flags_nul);

/* cross-worktree shared-store & v4 dep proofs (gate_windows_cross_syntax_selftest_shared.c) */
int wcs_selftest_shared_store(const char *base, const char *stub,
                              const char *flags);
int wcs_selftest_real_deps(const char *gate_src, const char *cc,
                           const char *base);
int wcs_selftest_depfile_parser(const char *base, const char *src,
                                const char *log);

/* flow (main gate file) */
int wcs_begin(int selftest_only);

#endif
