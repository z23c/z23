/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: Host entry for one-shot lane worktree bootstrap. */

#include "worktree_init.h"
#include "dev_script_dir.h"

#include <stdio.h>

#ifndef PATH_MAX
#define PATH_MAX 4096
#endif

int main(void)
{
    char root[PATH_MAX];
    if (zcl_dev_checkout_root(root, sizeof root) != 0) {
        fprintf(stderr, "worktree-init: cannot locate the checkout. Run this tool from the checkout's build/bin directory; if you moved the executable, restore it there and retry.\n");
        return 1;
    }
    return zcl_worktree_init(root);
}
