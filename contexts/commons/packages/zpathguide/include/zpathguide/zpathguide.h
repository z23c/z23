/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZPATHGUIDE_H
#define ZPATHGUIDE_H

#include <stdint.h>

enum { ZPG_SPACE = 15, ZPG_QUADS = 257, ZPG_DEPTH = 8 };
typedef struct { double x, y, z; } zpg_vec;
typedef struct { double u, v; } zpg_uv;
typedef struct { zpg_vec dir; double pdf; } zpg_sample_result;
typedef struct { double flux; unsigned first; } zpg_node;
typedef struct { zpg_node node[ZPG_QUADS]; unsigned used; } zpg_tree;
typedef struct {
    zpg_vec lo, hi;
    unsigned first, axis;
    uint64_t count;
    zpg_tree tree[2];
} zpg_room;
typedef struct {
    zpg_room room[ZPG_SPACE];
    unsigned used, frozen;
    uint64_t threshold;
} zpg_guide;

zpg_vec zpg_direction(zpg_uv uv);
zpg_uv zpg_coords(zpg_vec dir);
bool zpg_init(zpg_guide *g, zpg_vec lo, zpg_vec hi, uint64_t threshold);
bool zpg_splat(zpg_guide *g, zpg_vec pos, zpg_vec dir, double flux);
bool zpg_commit(zpg_guide *g);
double zpg_pdf(const zpg_guide *g, zpg_vec pos, zpg_vec dir);
zpg_sample_result zpg_sample(const zpg_guide *g, zpg_vec pos, zpg_uv random);

/* Draw one technique, then evaluate both densities at its direction. */
typedef enum { ZPG_INVALID, ZPG_BSDF, ZPG_GUIDE } zpg_choice;
zpg_choice zpg_select(double guide_chance, double random);
double zpg_weight(zpg_choice choice, double guide_chance, double guide_pdf, double bsdf_pdf);
uint64_t zpg_digest(const zpg_guide *g);

#endif
