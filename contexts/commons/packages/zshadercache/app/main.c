/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zshadercache/zshadercache.h"
#include <stdio.h>

int main(void)
{
    zsh_descriptor d = {zsh_hash("void main(){}", 13), zsh_hash("FOG=1", 5), 1, 2, 3, false};
    zsh_entry entry = {zsh_address(d), {"cached", 6}};
    zsh_blob fallback = {"fallback", 8};
    for (unsigned i = 0; i < 2; ++i) {
        zsh_blob b = zsh_lookup(&entry, zsh_address(d), fallback, NULL);
        printf("driver %llu uses %.*s\n", (unsigned long long)d.driver, (int)b.size,
               (const char *)b.data);
        ++d.driver;
    }
    return 0;
}
