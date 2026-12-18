/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: Seed a cold code index from the nearest sibling checkout's published generation instead of rescanning the whole tree.
 *
 * The first `code` query in a fresh worktree pays a full deterministic index
 * build (about 10 s and 427 MB of RSS against 0.22 s once the store exists),
 * though every worktree on a build host is a checkout of the SAME repository,
 * differing by a handful of files.
 *
 * The bytes that cost those seconds — the scan of every source file into
 * symbol, reference and per-file shard rows — depend on nothing but the source
 * bytes themselves, and codeindex_merkle.c already proves per file whether two
 * checkouts hold the same bytes. So a sibling's published generation is a valid
 * starting point for this one, and the only work left is the files that
 * actually differ. That is exactly what codeindex_incremental.c already does
 * for a single checkout across an edit; this file supplies it a donor.
 *
 * ── VERIFY, DON'T TRUST (the same rule codeindex_fetch.c states) ──
 * A donor is bytes, never authority. It is adopted only after:
 *   - its image passes the owner-controlled private-inode checks a canonical
 *     open applies (a group-writable or shared-link image is declined);
 *   - its store_format and ci_schema_version equal THIS binary's constants;
 *   - its sealed file inventory has at least one path in common with this
 *     checkout's live inventory; added and removed paths are refreshed just
 *     like changed paths, while a wholly foreign donor declines itself;
 *   - the checks are re-run against the STAGED COPY, so what is refreshed and
 *     published is the bytes that were verified, not the bytes that were
 *     inspected — and the staged pass is always the row-by-row comparison,
 *     never the sealed-root shortcut that ranking candidates is allowed to
 *     take.
 * The refreshed generation then has to pass `codeindex_is_stale` like any
 * other, in codeindex_build.c, before it is published. Any failure here returns
 * false and the caller performs the ordinary cold build: seeding is a cache of
 * work and never a weakening of what the index is allowed to answer.
 *
 * ── Finding the donors ──
 * Only git's own worktree registry is consulted: `<root>/.git` is the shared
 * directory in a main checkout and, in a linked worktree, a file naming that
 * worktree's admin directory whose `commondir` entry points back at the shared
 * one; `<common>/worktrees/<name>/gitdir` then names each sibling. This is the
 * same record `git worktree list --porcelain` prints, read directly because a
 * lookup does not justify widening this module's capability reach to
 * CAP_PROCESS. Nothing else is examined — the filesystem is never searched for
 * things that look like checkouts.
 *
 * ── Depfile bytes ──
 * The donor's `dep_root_sha3` is the hash of the depfile bytes of ITS build,
 * which carry its checkout root and compile epoch, so it differs between any
 * two checkouts and is not a donor criterion. The `includes` rows are instead
 * rewritten from a fresh parse of THIS checkout's depfiles and verified equal
 * to it (seed_reconcile_includes); `dep_root_sha3` is then restamped with this
 * checkout's own value. `dep_stat_root_sha3` describes local build artifacts
 * and is restamped by ci_build_store_incremental.
 */

#if !defined(_WIN32) && !defined(_DEFAULT_SOURCE)
#define _DEFAULT_SOURCE
#endif

#include "codeindex_priv.h"

#include "codeindex/codeindex_merkle.h"

#include "util/safe_alloc.h"

#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>

#if !defined(_WIN32)

#include <dirent.h>
#include <fcntl.h>
#include <sqlite3.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

/* Donor kinds, reported verbatim in the seeding diagnostic. */
#define CI_SEED_KIND_MAIN    "the main checkout"
#define CI_SEED_KIND_SIBLING "a sibling worktree"

enum {
    /* Keep at most this many eligible images, newest siblings first. */
    CI_SEED_MAX_DONORS = 128,
    /* Opening a candidate generation and comparing it is the one part of the
     * search that scales with the size of the repository, so only this many
     * candidates get that far. The search must not cost what the build it
     * avoids costs. */
    CI_SEED_MAX_COMPARISONS = 16,
    /* A donor is only worth adopting while replacing its differing rows stays
     * cheaper than the deterministic cold build. Bound it by a share of the
     * inventory, with a floor so a small tree is never excluded by rounding. */
    CI_SEED_CHANGED_SHARE = 4,
    CI_SEED_CHANGED_FLOOR = 64,
};

struct ci_seed_donor {
    char        root[CI_PATH_MAX];
    const char *kind;
    time_t      seconds;
    long        nanoseconds;
};

struct ci_seed_candidates {
    struct ci_seed_donor items[CI_SEED_MAX_DONORS];
    int                  count;
};

/* ── git's worktree registry, read as the plain files it is ───────────── */

/* One short single-line git record (a path). Trailing newline and carriage
 * return are stripped; anything longer than a path, unreadable, or replaced by
 * a symlink is simply not a record we will use. */
static bool seed_read_record(const char *path, char *out, size_t cap)
{
    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0) return false;
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) { close(fd); return false; }
    char buf[CI_PATH_MAX];
    ssize_t got = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (got <= 0 || (size_t)got == sizeof(buf) - 1) return false;
    if (memchr(buf, 0, (size_t)got)) return false;
    buf[got] = '\0';
    char *newline = strchr(buf, '\n');
    if (newline && newline[1]) return false;
    if (newline) *newline = '\0';
    size_t len = strlen(buf);
    while (len > 0 && (buf[len - 1] == '\r' || buf[len - 1] == ' '))
        buf[--len] = '\0';
    if (len == 0 || len + 1 > cap) return false;
    memcpy(out, buf, len + 1);
    return true;
}

/* "<checkout>/.git" → "<checkout>". A registry entry without that shape does
 * not name a checkout this seeding path can read a code index out of. */
static bool seed_checkout_of_gitdir(const char *gitdir, char out[CI_PATH_MAX])
{
    static const char tail[] = "/.git";
    const size_t tail_len = sizeof(tail) - 1;
    size_t len = strlen(gitdir);
    if (len <= tail_len || strcmp(gitdir + len - tail_len, tail) != 0)
        return false;
    size_t keep = len - tail_len;
    if (keep + 1 > CI_PATH_MAX) return false;
    memcpy(out, gitdir, keep);
    out[keep] = '\0';
    return true;
}

/* A linked worktree's `.git` file names its admin directory; that directory's
 * `commondir` entry names the shared git directory, absolute or relative to
 * the admin directory. */
static bool seed_common_dir_of_link(const char *dot_git, char out[CI_PATH_MAX])
{
    static const char prefix[] = "gitdir: ";
    char line[CI_PATH_MAX], relative[CI_PATH_MAX], commondir[CI_PATH_MAX];
    if (!seed_read_record(dot_git, line, sizeof(line)) ||
        strncmp(line, prefix, sizeof(prefix) - 1) != 0)
        return false;
    const char *admin = line + sizeof(prefix) - 1;
    if (admin[0] != '/') return false;
    int n = snprintf(commondir, sizeof(commondir), "%s/commondir", admin);
    if (n <= 0 || (size_t)n >= sizeof(commondir)) return false;
    if (!seed_read_record(commondir, relative, sizeof(relative))) return false;
    n = relative[0] == '/'
        ? snprintf(out, CI_PATH_MAX, "%s", relative)
        : snprintf(out, CI_PATH_MAX, "%s/%s", admin, relative);
    return n > 0 && (size_t)n < CI_PATH_MAX;
}

/* This checkout's shared git directory, or false when the checkout is not part
 * of a git worktree set this path can read. */
static bool seed_common_dir(const char *root, char out[CI_PATH_MAX])
{
    char dot_git[CI_PATH_MAX];
    int n = snprintf(dot_git, sizeof(dot_git), "%s/.git", root);
    if (n <= 0 || (size_t)n >= sizeof(dot_git)) return false;
    struct stat st;
    if (lstat(dot_git, &st) != 0) return false;
    if (S_ISDIR(st.st_mode)) {
        n = snprintf(out, CI_PATH_MAX, "%s", dot_git);
        return n > 0 && (size_t)n < CI_PATH_MAX;
    }
    if (!S_ISREG(st.st_mode)) return false;
    return seed_common_dir_of_link(dot_git, out);
}

/* Directory identity, so "is this candidate the checkout we are seeding?"
 * survives a relative root, a symlinked path, or a bind mount. */
static bool seed_same_directory(const char *left, const char *right)
{
    struct stat a, b;
    return stat(left, &a) == 0 && stat(right, &b) == 0 &&
           a.st_dev == b.st_dev && a.st_ino == b.st_ino;
}

/* Rank only private readable images; time affects availability, never trust. */
static int seed_open_image(const char *donor_root);

static bool seed_donor_newer(const struct ci_seed_donor *a,
                             const struct ci_seed_donor *b)
{
    if (a->seconds != b->seconds) return a->seconds > b->seconds;
    if (a->nanoseconds != b->nanoseconds) return a->nanoseconds > b->nanoseconds;
    return strcmp(a->root, b->root) < 0;
}

static bool seed_donor_metadata(struct ci_seed_donor *donor, const char *root,
                                const char *kind)
{
    int fd = seed_open_image(root);
    if (fd < 0) return false;
    struct stat st;
    bool ok = fstat(fd, &st) == 0;
    if (close(fd) != 0) ok = false;
    if (!ok || strlen(root) >= sizeof(donor->root)) return false;
    ci_cpy(donor->root, sizeof(donor->root), root);
    donor->kind = kind;
#if defined(__APPLE__)
    donor->seconds = st.st_mtimespec.tv_sec;
    donor->nanoseconds = st.st_mtimespec.tv_nsec;
#else
    donor->seconds = st.st_mtim.tv_sec;
    donor->nanoseconds = st.st_mtim.tv_nsec;
#endif
    return true;
}

static void seed_push_donor(struct ci_seed_candidates *cands, const char *root,
                            const char *self, const char *kind)
{
    if (seed_same_directory(root, self)) return;
    for (int i = 0; i < cands->count; i++)
        if (strcmp(cands->items[i].root, root) == 0) return;
    struct ci_seed_donor donor;
    if (!seed_donor_metadata(&donor, root, kind)) return;
    int start = cands->count && strcmp(cands->items[0].kind, CI_SEED_KIND_MAIN) == 0 ? 1 : 0;
    int pos = start;
    while (pos < cands->count && seed_donor_newer(&cands->items[pos], &donor)) pos++;
    if (pos >= CI_SEED_MAX_DONORS) return;
    int end = cands->count < CI_SEED_MAX_DONORS ? cands->count++ : CI_SEED_MAX_DONORS - 1;
    for (int i = end; i > pos; i--) cands->items[i] = cands->items[i - 1];
    cands->items[pos] = donor;
}
static void seed_collect_worktrees(const char *common, const char *self,
                                   struct ci_seed_candidates *cands)
{
    char registry[CI_PATH_MAX];
    int n = snprintf(registry, sizeof(registry), "%s/worktrees", common);
    if (n <= 0 || (size_t)n >= sizeof(registry)) return;
    DIR *dir = opendir(registry);
    if (!dir) return;
    const struct dirent *entry;
    while ((entry = readdir(dir)) != NULL) {
        if (entry->d_name[0] == '.') continue;
        char record[CI_PATH_MAX], gitdir[CI_PATH_MAX], checkout[CI_PATH_MAX];
        n = snprintf(record, sizeof(record), "%s/%s/gitdir", registry,
                     entry->d_name);
        if (n <= 0 || (size_t)n >= sizeof(record)) continue;
        if (!seed_read_record(record, gitdir, sizeof(gitdir))) continue;
        if (!seed_checkout_of_gitdir(gitdir, checkout)) continue;
        seed_push_donor(cands, checkout, self, CI_SEED_KIND_SIBLING);
    }
    closedir(dir);
}

static void seed_collect_donors(const char *root,
                                struct ci_seed_candidates *cands)
{
    char common[CI_PATH_MAX], main_checkout[CI_PATH_MAX];
    if (!seed_common_dir(root, common)) return;
    /* The shared git directory lives inside the main checkout, so its parent
     * IS that checkout. Taken as a path rather than by trimming a "/.git"
     * suffix, because `commondir` legitimately spells it relatively (git
     * writes "../.." there) and a candidate that turns out not to be a
     * checkout simply has no index.kv to open. */
    int n = snprintf(main_checkout, sizeof(main_checkout), "%s/..", common);
    if (n > 0 && (size_t)n < sizeof(main_checkout))
        seed_push_donor(cands, main_checkout, root, CI_SEED_KIND_MAIN);
    seed_collect_worktrees(common, root, cands);
}

/* ── reading one donor's published generation ─────────────────────────── */

/* The private owner-controlled inode discipline a canonical open applies:
 * ours, no group/other write, and for the image itself a single-linked
 * non-empty regular file. */
static bool seed_inode_is_private(int fd, bool directory)
{
    struct stat st;
    if (fstat(fd, &st) != 0 || st.st_uid != geteuid() ||
        (st.st_mode & (S_IWGRP | S_IWOTH)))
        return false;
    if (directory) return S_ISDIR(st.st_mode);
    return S_ISREG(st.st_mode) && st.st_nlink == 1 && st.st_size > 0;
}

static int seed_open_image(const char *donor_root)
{
    char derived[CI_PATH_MAX];
    int n = snprintf(derived, sizeof(derived), "%s/.codeindex", donor_root);
    if (n <= 0 || (size_t)n >= sizeof(derived)) return -1;
    int dirfd = open(derived, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
    if (dirfd < 0) return -1;
    if (!seed_inode_is_private(dirfd, true)) {
        close(dirfd);
        return -1;
    }
    int fd = openat(dirfd, "index.kv", O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    close(dirfd);
    if (fd < 0) return -1;
    if (!seed_inode_is_private(fd, false)) {
        close(fd);
        return -1;
    }
    return fd;
}

static bool seed_meta_equals(struct ci_store *store, const char *key,
                             const char *expect, size_t expect_len)
{
    char value[64];
    size_t len = 0;
    bool found = false;
    if (expect_len > sizeof(value)) return false;
    if (!ci_store_meta_get(store, key, value, sizeof(value), &len, &found))
        return false;
    return found && len == expect_len && memcmp(value, expect, expect_len) == 0;
}

/* A generation this exact binary could have produced. A store written by a
 * different derived layout is not repaired and not adopted. */
static bool seed_generation_matches_binary(struct ci_store *store)
{
    return seed_meta_equals(store, "store_format", CI_STORE_FORMAT,
                            sizeof(CI_STORE_FORMAT) - 1) &&
           seed_meta_equals(store, "ci_schema_version", CI_SCHEMA_VERSION,
                            sizeof(CI_SCHEMA_VERSION) - 1);
}

static int seed_changed_limit(int current_count)
{
    int share = current_count / CI_SEED_CHANGED_SHARE;
    return share > CI_SEED_CHANGED_FLOOR ? share : CI_SEED_CHANGED_FLOOR;
}

/* Deltas above the acceptance limit are rejected anyway; their diff may stop
 * at this capacity. The current_count minimum is a diff API requirement. */
static int seed_scratch_capacity(int current_count)
{
    int limit = seed_changed_limit(current_count);
    return limit > current_count ? limit : current_count;
}

/* Compare a candidate generation against this checkout's live Merkle leaves.
 * Returns the number of added, removed, or changed source paths, or -1 when
 * the candidate is incompatible or shares no path with this checkout. */
static int seed_distance(struct ci_store *store,
                         const struct ci_merkle_leaf *current,
                         int current_count, struct ci_merkle_leaf *scratch)
{
    if (!seed_generation_matches_binary(store)) return -1;
    bool inventory_same = false;
    int overlap = 0;
    int changed = ci_store_diff_merkle_leaves(store, current, current_count,
                                              scratch, seed_scratch_capacity(current_count),
                                              &inventory_same, &overlap);
    return overlap > 0 ? changed : -1;
}

/* How far is this donor from describing THIS checkout? Zero when its sealed
 * source Merkle root equals the one codeindex_merkle.c just computed here —
 * one 32-byte comparison that settles inventory and content together, and the
 * ordinary case on a build host where every lane worktree starts at the same
 * base. Otherwise count added, removed, and changed source paths, rejecting
 * incompatible stores and donors with no overlapping path. */
static int seed_donor_distance(struct ci_store *donor,
                               const struct ci_merkle_leaf *current,
                               int current_count,
                               struct ci_merkle_leaf *scratch,
                               const uint8_t merkle_root[32])
{
    if (!seed_generation_matches_binary(donor)) return -1;
    if (seed_meta_equals(donor, "source_merkle_root_sha3",
                         (const char *)merkle_root, 32))
        return 0;
    bool inventory_same = false;
    int overlap = 0;
    int changed = ci_store_diff_merkle_leaves(donor, current, current_count,
                                              scratch, seed_scratch_capacity(current_count),
                                              &inventory_same, &overlap);
    return overlap > 0 ? changed : -1;
}

/* An absent or unusable image is not a candidate that was compared: it costs
 * one failed open and must not spend the comparison budget below. */
enum { CI_SEED_NO_GENERATION = -2 };

static int seed_candidate_distance(const char *donor_root,
                                   const struct ci_merkle_leaf *current,
                                   int current_count,
                                   struct ci_merkle_leaf *scratch,
                                   const uint8_t merkle_root[32])
{
    int fd = seed_open_image(donor_root);
    if (fd < 0) return CI_SEED_NO_GENERATION;
    /* Takes ownership of the descriptor on success and on failure alike. */
    struct ci_store *donor = ci_store_open_readonly_fd(fd);
    if (!donor) return CI_SEED_NO_GENERATION;
    int distance = seed_donor_distance(donor, current, current_count, scratch,
                                       merkle_root);
    ci_store_close(donor);
    return distance;
}

/* The nearest reconcilable donor, or -1. Nearest is fewest differing paths —
 * the number of row removals and rescans the refresh has to perform. A donor
 * that seals this exact
 * tree ends the search. Eligible images are first ranked by mtime; only the
 * first CI_SEED_MAX_COMPARISONS readable ones are compared at all, because
 * that comparison is the part of the search whose cost grows with the
 * repository. */
static int seed_choose_donor(const struct ci_seed_candidates *cands,
                             const struct ci_merkle_leaf *current,
                             int current_count,
                             struct ci_merkle_leaf *scratch,
                             const uint8_t merkle_root[32])
{
    const int limit = seed_changed_limit(current_count);
    int best = -1, examined = 0, best_distance = -1;
    for (int i = 0;
         i < cands->count && examined < CI_SEED_MAX_COMPARISONS; i++) {
        int distance = seed_candidate_distance(cands->items[i].root, current,
                                               current_count, scratch,
                                               merkle_root);
        if (distance == CI_SEED_NO_GENERATION) continue;
        /* One generation was opened and compared: that is the cost this
         * budget exists to bound, so it counts even when it declines. */
        examined++;
        if (distance == 0) return i;
        if (distance < 0 || distance > limit) continue;
        if (best < 0 || distance < best_distance) {
            best = i;
            best_distance = distance;
        }
    }
    return best;
}
/* ── refreshing the staged copy onto this checkout ────────────────────── */

/* Re-verify the STAGED bytes and replace the rows of every file that differs.
 * The diff is recomputed here rather than carried over from donor selection so
 * the rows that get replaced are derived from the image actually staged. */
static bool seed_write_receipt(struct ci_store *staged, const char *kind,
                               int refreshed)
{
    char files[24];
    int n = snprintf(files, sizeof(files), "%d", refreshed);
    return n > 0 && (size_t)n < sizeof(files) &&
           ci_store_meta_set(staged, "build_seed_donor", kind, strlen(kind)) &&
           ci_store_meta_set(staged, "build_seed_files", files, (size_t)n);
}

static bool seed_refresh_staged(const char *root, int stagefd,
                                const struct ci_merkle_leaf *current,
                                int current_count,
                                struct ci_merkle_leaf *scratch,
                                const uint8_t dep_stat[32],
                                const uint8_t merkle_root[32],
                                const struct ci_dep_stat_inventory *expected_inv,
                                const char *kind, int *refreshed)
{
    struct ci_store *staged = ci_store_open_rw_fd(stagefd);
    if (!staged) return false;
    /* Deliberately the row-by-row comparison and never the sealed-root
     * shortcut donor RANKING is allowed to take: what gets published is
     * verified against the rows it actually holds. */
    int changed = seed_distance(staged, current, current_count, scratch);
    bool ok = changed >= 0;
    if (ok) ok = ci_pages_discard(staged);
    if (ok) ok = ci_build_store_incremental_with_expected(root, staged, scratch,
        changed, dep_stat, merkle_root, expected_inv);
    if (ok) ok = seed_write_receipt(staged, kind, changed);
    ci_store_close(staged);
    if (ok) *refreshed = changed;
    return ok;
}

static bool seed_copy_donor(const char *donor_root, int stagefd)
{
    int image_fd = seed_open_image(donor_root);
    if (image_fd < 0) return false;
    bool ok = ci_copy_image_fd(image_fd, stagefd);
    close(image_fd);
    return ok;
}

static bool seed_stage_posix(const char *root, int stagefd,
                             const struct ci_merkle_leaf *current,
                             int current_count, const uint8_t dep_stat[32],
                             const uint8_t merkle_root[32],
                             const struct ci_dep_stat_inventory *expected_inv,
                             struct ci_seed_outcome *outcome)
{
    struct ci_seed_candidates *cands =
        zcl_calloc(1, sizeof(*cands), "ci_seed_donors");
    struct ci_merkle_leaf *scratch =
        zcl_calloc((size_t)seed_scratch_capacity(current_count),
                   sizeof(*scratch), "ci_seed_changed");
    int best = -1, refreshed = 0;
    bool ok = cands != NULL && scratch != NULL;
    if (ok) {
        seed_collect_donors(root, cands);
        best = seed_choose_donor(cands, current, current_count, scratch,
                                 merkle_root);
        ok = best >= 0;
    }
    ok = ok && seed_copy_donor(cands->items[best].root, stagefd) &&
         seed_refresh_staged(root, stagefd, current, current_count, scratch,
                             dep_stat, merkle_root, expected_inv,
                             cands->items[best].kind,
                             &refreshed);
    if (ok) {
        outcome->seeded = true;
        outcome->files_refreshed = refreshed;
        ci_cpy(outcome->donor_kind, sizeof(outcome->donor_kind),
               cands->items[best].kind);
    }
    free(cands);
    free(scratch);
    return ok;
}

/* Accept only a direct, real admin directory in the shared registry. */
static bool seed_child_admin(const char *shared, const char *path,
                             char admin[CI_PATH_MAX])
{
    char registry[CI_PATH_MAX], canonical[CI_PATH_MAX];
    struct stat st;
    int n = snprintf(registry, sizeof registry, "%s/worktrees", shared);
    if (n <= 0 || (size_t)n >= sizeof registry ||
        lstat(registry, &st) != 0 || !S_ISDIR(st.st_mode) ||
        !realpath(registry, canonical)) return false;
    size_t len = strlen(canonical);
    if (strncmp(path, canonical, len) != 0 || path[len] != '/' ||
        !path[len + 1] || strchr(path + len + 1, '/')) return false;
    return lstat(path, &st) == 0 && S_ISDIR(st.st_mode) &&
           realpath(path, admin) && strcmp(admin, path) == 0;
}

/* Require the registry backlink to identify this exact marker. */
static bool seed_child_backlink(const char *admin, const char *marker)
{
    char record[CI_PATH_MAX], target[CI_PATH_MAX];
    char back[CI_PATH_MAX], expected[CI_PATH_MAX];
    int n = snprintf(record, sizeof record, "%s/gitdir", admin);
    return n > 0 && (size_t)n < sizeof record &&
        seed_read_record(record, target, sizeof target) && target[0] == '/' &&
        realpath(target, back) && realpath(marker, expected) &&
        strcmp(back, expected) == 0;
}

static bool seed_registered_child(const char *root, const char *marker,
                                  const char *line)
{
    char common[CI_PATH_MAX], shared[CI_PATH_MAX], admin[CI_PATH_MAX];
    if (!seed_common_dir(root, common) || !realpath(common, shared) ||
        strncmp(line, "gitdir: ", 8) != 0 || line[8] != '/') return false;
    return seed_child_admin(shared, line + 8, admin) &&
           seed_child_backlink(admin, marker);
}

#endif /* !_WIN32 */

/* Verify both sides of Git's linked-worktree registration before excluding it. */
int ci_seed_worktree_boundary(const char *root, const char *child)
{
#if defined(_WIN32)
    (void)root;
    char marker[CI_PATH_MAX];
    struct stat st;
    int n = snprintf(marker, sizeof marker, "%s/.git", child);
    if (n <= 0 || (size_t)n >= sizeof marker) return -1;
    if (stat(marker, &st) == 0) return -1;
    return errno == ENOENT ? 0 : -1;
#else
    char marker[CI_PATH_MAX], line[CI_PATH_MAX];
    struct stat st;
    int n = snprintf(marker, sizeof marker, "%s/.git", child);
    if (n <= 0 || (size_t)n >= sizeof marker) return -1;
    if (lstat(marker, &st) != 0) return errno == ENOENT ? 0 : -1;
    if (!S_ISREG(st.st_mode) || !seed_read_record(marker, line, sizeof line))
        return -1;
    return seed_registered_child(root, marker, line) ? 1 : -1;
#endif
}

/* A generation patched in place descends from whatever produced it, but the
 * file count in a seeding receipt describes ONE publication. Clearing it keeps
 * the receipt a statement about the generation that carries it rather than an
 * inherited claim no later publication re-earned. */
void ci_seed_receipt_clear(struct ci_store *store)
{
    if (!store) return;
    (void)ci_store_meta_set(store, "build_seed_donor", "", 0);
    (void)ci_store_meta_set(store, "build_seed_files", "", 0);
}

/* One public definition above the platform split (check-arm-symbol-single).
 * The native Windows publisher does not stage through an integer descriptor,
 * so there is no Windows arm to dispatch to and a cold build there stays a
 * cold build. */
bool ci_seed_stage_generation(const char *root, int stagefd,
                              const struct ci_merkle_leaf *current,
                              int current_count, const uint8_t dep_stat[32],
                              const uint8_t merkle_root[32],
                              struct ci_seed_outcome *outcome)
{
    return ci_seed_stage_generation_with_expected(root, stagefd, current,
        current_count, dep_stat, merkle_root, NULL, outcome);
}

bool ci_seed_stage_generation_with_expected(
    const char *root, int stagefd, const struct ci_merkle_leaf *current,
    int current_count, const uint8_t dep_stat[32], const uint8_t merkle_root[32],
    const struct ci_dep_stat_inventory *expected_inv, struct ci_seed_outcome *outcome)
{
    if (!outcome) return false;
    memset(outcome, 0, sizeof(*outcome));
    if (!root || !root[0] || stagefd < 0 || !current || current_count <= 0 ||
        !dep_stat || !merkle_root)
        return false;
#if defined(_WIN32)
    (void)expected_inv;
    return false;
#else
    return seed_stage_posix(root, stagefd, current, current_count, dep_stat,
                            merkle_root, expected_inv, outcome);
#endif
}
