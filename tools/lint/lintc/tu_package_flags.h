/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * Purpose: project discovered include roots onto the monorepo build. */
#ifndef TU_PACKAGE_FLAGS_H
#define TU_PACKAGE_FLAGS_H
#include <string.h>

#define TU_PACKAGES "contexts/commons/packages/"

static inline const char *tu_relative(const char *p)
{
    return !strncmp(p, "./", 2) ? p + 2 : p;
}

static inline bool tu_package_source(const char *path)
{
    return !strncmp(tu_relative(path), TU_PACKAGES, sizeof TU_PACKAGES - 1);
}

/* Public namespaces used by the node, tools, apps and tests, including
 * zdogfight's public dependency on zprng. Package TUs retain the complete
 * sorted search path for their own headers and cross-package dependencies. */
static inline bool tu_monorepo_flag(const char *flag)
{
    static const char *const roots[] = {
        "zbase64/include", "zcrc/include", "zdogfight/include", "zdogview/include",
        "zhex/include", "zjsonp/include", "zmap/include", "zplaytest/include",
        "zprng/include", "zripemd/include", "zsha256/include", "ztasks/include",
        "zutf8/include"
    };
    if (strncmp(flag, "-I", 2) || !tu_package_source(flag + 2)) return true;
    const char *name = tu_relative(flag + 2) + sizeof TU_PACKAGES - 1;
    for (size_t i = 0; i < sizeof roots / sizeof roots[0]; i++)
        if (!strcmp(name, roots[i])) return true;
    return false;
}
#endif
