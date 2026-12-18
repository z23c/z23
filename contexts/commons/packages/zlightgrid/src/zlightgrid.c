/* SPDX-License-Identifier: Apache-2.0 */
#include "zlg_internal.h"
#include <string.h>

static uint64_t word(uint64_t crc, uint64_t bits) {
    crc ^= bits;
    for (int i = 0; i < 64; i++)
        crc = (crc << 1) ^ ((crc >> 63) ? UINT64_C(0x42f0e1eba9ea3693) : 0);
    return crc;
}
static uint64_t scalar(uint64_t crc, double d) {
    static_assert(sizeof(double) == sizeof(uint64_t));
    uint64_t bits;
    memcpy(&bits, &d, sizeof bits);
    return word(crc, bits);
}
static uint64_t vector(uint64_t crc, zlg_vec p) {
    return scalar(scalar(scalar(crc, p.x), p.y), p.z);
}
uint64_t zlg_digest(const zlg_grid *g) {
    if (!g || !g->ready)
        return 0;
    zlg_view v = g->view;
    uint64_t crc = word(word(word(0, v.nx), v.ny), v.nz);
    crc = scalar(scalar(scalar(scalar(crc, v.near_z), v.far_z), v.tan_x), v.tan_y);
    for (size_t i = 0; i < g->count; i++) {
        const zlg_cell *c = g->cells + i;
        crc = vector(vector(crc, c->lo), c->hi);
        crc = word(word(crc, c->offset), c->count);
    }
    for (size_t i = 0; i < g->used; i++)
        crc = word(crc, g->indices[i]);
    return crc;
}
