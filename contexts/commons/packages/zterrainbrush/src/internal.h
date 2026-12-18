/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZTB_INTERNAL_H
#define ZTB_INTERNAL_H

#include "zterrainbrush/zterrainbrush.h"
#include <math.h>
#include <string.h>

enum { ZTB_FIRST_SPLAT = 1, ZTB_WATER_PLANE = 5, ZTB_FIRST_FOLIAGE = 6, ZTB_LAYERS = 10 };
#define ZTB_ELEVATION_LIMIT 1e12

typedef struct {
    ztb_editor *editor;
    const ztb_brush *brush;
    ztb_dirty area;
} ztb_dab;

double *ztb_layer(ztb_field f, unsigned layer);
bool ztb_external(const ztb_editor *e, const void *p, size_t n);
bool ztb_separate(const void *a, size_t n, const void *b, size_t m);
bool ztb_elevation(double y);
void ztb_update_bounds(ztb_editor *e);
void ztb_mark(const ztb_editor *e, ztb_dirty *dirty, uint32_t key);
uint32_t ztb_find(const ztb_editor *e, uint32_t key);
void ztb_record(ztb_editor *e, uint32_t key, const double *value, ztb_dirty *dirty);

double ztb_weight(const ztb_dab *dab, size_t x, size_t z);
double ztb_sculpt(const ztb_dab *dab, size_t x, size_t z, double weight);
void ztb_erode(const ztb_dab *dab);
unsigned ztb_paint(const ztb_dab *dab, size_t i, double weight, double out[ZTB_CHANNELS]);

#endif
