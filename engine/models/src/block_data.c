/* Copyright 2026 Rhett Creighton - Apache License 2.0 */

#include "models/block_data.h"
#include "util/file_tree_ops.h"
#include "util/log_macros.h"
#include <dirent.h>
#include <errno.h>
#include <limits.h>
#include "platform/directory_compat.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

/* Glob-equivalent filter for the fd-based tree copy: selects only regular
 * files whose name matches `<prefix>*.dat` (i.e. "blk*.dat" / "rev*.dat"),
 * replacing the shell `cp -au 'src'/blk*.dat 'dst'/` glob without a shell.
 * ctx is a `const char *` prefix ("blk" or "rev"). */
static bool dat_glob_filter(const char *name, bool is_dir, void *ctx)
{
    if (is_dir || !name || !ctx)
        return false;
    const char *prefix = ctx;
    size_t pl = strlen(prefix);
    if (strncmp(name, prefix, pl) != 0)
        return false;
    size_t nl = strlen(name);
    return nl >= 4 && strcmp(name + nl - 4, ".dat") == 0;
}

static bool count_dat_files(const char *dir, const char *prefix,
                            int *count, int64_t *bytes)
{
    *count = 0;
    *bytes = 0;
    DIR *d = opendir(dir);
    if (!d) return false;

    bool ok = true;
    for (;;) {
        errno = 0;
        struct dirent *ent = readdir(d);
        if (!ent) {
            ok = errno == 0;
            break;
        }
        if (!dat_glob_filter(ent->d_name, false, (void *)prefix)) continue;
        char path[1024];
        int written = snprintf(path, sizeof(path), "%s/%s", dir, ent->d_name);
        struct stat st;
        if (written < 0 || (size_t)written >= sizeof(path) || stat(path, &st) != 0) {
            ok = false;
            break;
        }
        if (!S_ISREG(st.st_mode)) continue;
        if (*count == INT_MAX || st.st_size < 0 ||
            (uintmax_t)st.st_size > (uintmax_t)(INT64_MAX - *bytes)) {
            ok = false;
            break;
        }
        (*count)++;
        *bytes += (int64_t)st.st_size;
    }
    return closedir(d) == 0 && ok;
}

bool block_data_validate(struct block_data *bd, struct ar_errors *errors)
{
    if (!bd || !errors) return false;
    ar_errors_clear(errors);
    bd->num_blk_files = 0;
    bd->num_rev_files = 0;
    bd->blk_bytes = 0;
    bd->rev_bytes = 0;
    bd->copy_blk_ok = false;
    bd->copy_rev_ok = false;

    validates_string_present(errors, bd->src_dir, "src_dir");
    validates_string_present(errors, bd->dst_dir, "dst_dir");
    if (ar_errors_any(errors))
        return false;

    struct stat st;
    validates_custom(errors,
                     stat(bd->src_dir, &st) == 0 && S_ISDIR(st.st_mode),
                     "src_dir", "is not a directory");
    if (ar_errors_any(errors))
        return false;

    validates_custom(errors,
        count_dat_files(bd->src_dir, "blk", &bd->num_blk_files, &bd->blk_bytes) &&
        count_dat_files(bd->src_dir, "rev", &bd->num_rev_files, &bd->rev_bytes),
        "src_dir", "cannot count block files or their sizes");

    validates_positive(errors, bd, num_blk_files);

    return !ar_errors_any(errors);
}

bool block_data_save(struct block_data *bd)
{
    bd->copy_blk_ok = false;
    bd->copy_rev_ok = false;

    struct stat st;
    if (stat(bd->dst_dir, &st) != 0)
        platform_directory_create(bd->dst_dir, 0700);

    /* `cp -au 'src'/blk*.dat 'dst'/` — copy newer-or-missing blk*.dat files,
     * preserving their timestamps (cp -a), via the single fd-based walker with
     * a glob-equivalent filter. No shell. */
    printf("block_data: copying %d blk files (%.1f GB)...\n",
           bd->num_blk_files,
           (double)bd->blk_bytes / (1024.0 * 1024.0 * 1024.0));
    fflush(stdout);
    struct zcl_result rb = zcl_tree_copy(
        bd->src_dir, bd->dst_dir,
        ZCL_COPY_UPDATE_ONLY | ZCL_COPY_PRESERVE_TIMES,
        dat_glob_filter, (void *)"blk");
    bd->copy_blk_ok = rb.ok;
    if (!rb.ok)
        LOG_WARN("block_data", "Could not copy the block files: %s. Check source access, destination write permissions, and free disk space before retrying.", rb.message);

    if (bd->num_rev_files > 0) {
        printf("block_data: copying %d rev files...\n", bd->num_rev_files);
        fflush(stdout);
        struct zcl_result rr = zcl_tree_copy(
            bd->src_dir, bd->dst_dir,
            ZCL_COPY_UPDATE_ONLY | ZCL_COPY_PRESERVE_TIMES,
            dat_glob_filter, (void *)"rev");
        bd->copy_rev_ok = rr.ok;
        if (!rr.ok)
            LOG_WARN("block_data", "Could not copy the block undo files: %s. Check source access, destination write permissions, and free disk space before retrying.", rr.message);
    } else {
        bd->copy_rev_ok = true;
    }

    return bd->copy_blk_ok && bd->copy_rev_ok;
}
