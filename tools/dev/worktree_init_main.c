/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: Host entry for one-shot lane worktree bootstrap. */

#include "worktree_init.h"
#include "dev_script_dir.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifndef PATH_MAX
#define PATH_MAX 4096
#endif

static int wi_package_main(int argc, char *argv[])
{
    if ((argc - 1) % 2 != 0)
        return 1;
    size_t count = (size_t)(argc - 1) / 2;
    const char **packages = calloc(count, sizeof *packages); // raw-alloc-ok:standalone-build-tool
    if (packages == NULL) {
        fprintf(stderr, "worktree-init: cannot allocate package options\n");
        return 1;
    }
    for (size_t i = 0; i < count; i++) {
        if (strcmp(argv[2 * i + 1], "--sparse-package") != 0) {
            free(packages);
            return 1;
        }
        packages[i] = argv[2 * i + 2];
    }
    int rc = worktree_init_apply_sparse_packages(".", packages, count);
    free(packages);
    return rc;
}

int main(int argc, char *argv[])
{
    char root[PATH_MAX];
    if (argc > 1) {
        int rc = wi_package_main(argc, argv);
        if (rc != 0)
            fprintf(stderr, "usage (from worktree root): worktree-init --sparse-package NAME [--sparse-package NAME ...]\n");
        return rc;
    }
    if (zcl_dev_checkout_root(root, sizeof root) != 0) {
        fprintf(stderr, "worktree-init: cannot locate the checkout. Run this tool from the checkout's build/bin directory; if you moved the executable, restore it there and retry.\n");
        return 1;
    }
    return zcl_worktree_init(root);
}
