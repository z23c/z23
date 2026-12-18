/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZB_ELEMENT_H
#define ZB_ELEMENT_H
#include "zbeamfem/zbeamfem.h"

typedef struct {
    double k[12][12], axes[3][3], length;
    size_t index[12];
} zb_element;

zb_status zb_form(zb_element *e, const zb_node *nodes, const zb_member *m);
zb_status zb_recover(const zb_element *e, const zb_member *m,
                     const double *u, zb_result *r);
#endif
