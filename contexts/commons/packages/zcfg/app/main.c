/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zcfg/zcfg.h"

#include <inttypes.h>
#include <stdio.h>

int main(void)
{
    struct zcg_entry entries[4];
    struct zcg_store s;
    char text[256];
    size_t len;
    const char config[] = "# local settings\nvolume=0.75\nname=Room #2\nmuted=false\nlimit=16\n";
    if (!zcg_store_init(&s, entries, 4) ||
        !zcg_reg_double(&s, "volume", 1, 0, 1) ||
        !zcg_reg_str(&s, "name", "") ||
        !zcg_reg_bool(&s, "muted", true) ||
        !zcg_reg_int64(&s, "limit", 8, 1, 32) ||
        !zcg_apply_text(&s, config, sizeof config - 1) ||
        !zcg_serialize(&s, text, sizeof text, &len)) {
        fputs("Cannot load or serialize settings\n", stderr);
        return 1;
    }
    uint64_t hash = UINT64_C(14695981039346656037);
    for (size_t i = 0; i < len; ++i)
        hash = (hash ^ (unsigned char)text[i]) * UINT64_C(1099511628211);
    printf("%sFNV-1a-64 %016" PRIx64 "\n", text, hash);
    return 0;
}
