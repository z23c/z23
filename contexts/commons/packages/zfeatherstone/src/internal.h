/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zfeatherstone/zfeatherstone.h"
#include <math.h>

bool zf_prepare(const zf_model *, const zf_state *, zf_work *,
                const zf_joints *, void *, size_t);
bool zf_finite(zf_spatial v);
bool zf_matrix_ok(const zf_matrix *m);
zf_spatial zf_add(zf_spatial a, double scale, zf_spatial b);
