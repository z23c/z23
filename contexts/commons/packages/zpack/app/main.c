/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zpack/zpack.h"

#include <inttypes.h>
#include <stdio.h>

int main(void)
{
    uint8_t buf[64], frame[80];
    struct zpack_enc e = {.data = buf, .cap = sizeof buf, .strict = true};
    size_t n;
    if (!zpack_enc_str(&e, 2, "new", 3) || !zpack_enc_u64(&e, 1, 300) ||
        !zpack_seal_frame(&e, 2, frame, sizeof frame, &n)) return 1;

    struct zpack_dec d;
    uint16_t version;
    if (!zpack_open_frame(frame, n, true, &version, &d)) return 1;
    while (d.len) {
        uint16_t id;
        enum zpack_wire_type type;
        if (!zpack_dec_peek(&d, &id, &type)) return 1;
        if (id != 1) {
            if (!zpack_dec_skip(&d)) return 1;
            continue;
        }
        struct zpack_field f;
        if (type != ZPACK_U64 || !zpack_dec_next(&d, &f)) return 1;
        printf("schema %u, count %" PRIu64 "\n", (unsigned)version, f.value.u64);
    }
    return 0;
}
