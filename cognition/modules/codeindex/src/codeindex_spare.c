/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: Retire the legacy derived staging spare under the rebuild lock.
 */
#include "codeindex_priv.h"

#if !defined(_WIN32)
#include <unistd.h>

void ci_spare_discard(int dirfd)
{
    if (dirfd >= 0) (void)unlinkat(dirfd, "index.kv.spare", 0);
}
#endif
