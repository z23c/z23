/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zdds/zdds.h"

#include <inttypes.h>
#include <stdio.h>
#include <string.h>

static void put32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v & 255u);
    p[1] = (uint8_t)((v >> 8) & 255u);
    p[2] = (uint8_t)((v >> 16) & 255u);
    p[3] = (uint8_t)((v >> 24) & 255u);
}

static uint32_t preamble(uint8_t *dst, uint32_t w, uint32_t h, uint32_t fourcc)
{
    memset(dst, 0, 128u);
    put32(dst, 0x20534444u);
    put32(dst + 4, 124u);
    put32(dst + 8, 0x1007u);
    put32(dst + 12, h);
    put32(dst + 16, w);
    put32(dst + 24, 1u);
    put32(dst + 28, 1u);
    put32(dst + 76, 32u);
    put32(dst + 80, 4u);
    put32(dst + 84, fourcc);
    put32(dst + 108, 0x1000u);
    return 128u;
}

static int show_dxt1(void)
{
    uint8_t buf[160];
    zdds_desc d;
    zdds_span sp;
    uint32_t n = preamble(buf, 3u, 5u, 0x31545844u);
    memset(buf + n, 0x11, 16u);
    n += 16u;
    if (zdds_inspect(buf, n, &d) != ZDDS_OK) {
        return 1;
    }
    if (zdds_subresource(buf, n, &d, 0, 0, 0, &sp) != ZDDS_OK) {
        return 1;
    }
    if (d.format != ZDDS_FMT_BC1 || sp.length != 16u || sp.ptr[0] != 0x11) {
        return 1;
    }
    printf("dxt1 format=%u offset=%" PRIu64 " length=%" PRIu64 "\n",
           d.format, sp.offset, sp.length);
    return 0;
}

static int show_dx10(void)
{
    uint8_t buf[192] = {0};
    zdds_desc d;
    zdds_span sp;
    uint32_t n = preamble(buf, 2u, 2u, 0x30315844u);
    put32(buf + 128, 28u);
    put32(buf + 132, 3u);
    put32(buf + 140, 1u);
    memset(buf + 148, 0x22, 16u);
    n = 164u;
    if (zdds_inspect(buf, n, &d) != ZDDS_OK) {
        return 1;
    }
    if (zdds_subresource(buf, n, &d, 0, 0, 0, &sp) != ZDDS_OK) {
        return 1;
    }
    if (d.format != ZDDS_FMT_R8G8B8A8_UNORM || sp.length != 16u) {
        return 1;
    }
    printf("dx10 format=%u offset=%" PRIu64 " length=%" PRIu64 "\n",
           d.format, sp.offset, sp.length);
    return 0;
}

int main(void)
{
    if (show_dxt1() != 0 || show_dx10() != 0) {
        fprintf(stderr, "zdds: %s\n", zdds_status_name(ZDDS_ERR_PAYLOAD));
        return 1;
    }
    return 0;
}
