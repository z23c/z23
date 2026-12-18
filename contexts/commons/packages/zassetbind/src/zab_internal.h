/* SPDX-License-Identifier: Apache-2.0 */
#ifndef ZAB_INTERNAL_H
#define ZAB_INTERNAL_H

#include "zassetbind/zassetbind.h"
#include <math.h>
#include <string.h>

#define ZAB_SCRATCH_MAGIC UINT32_C(0x5a414231)

bool zab_matrix_to_trs(const float matrix[16], zanim_trs *out);
bool zab_quat_normalize(zanim_quat *rotation);
bool zab_unit_scale(const zanim_vec3 *scale);
zanim_trs zab_trs_multiply(zanim_trs parent, zanim_trs child);
zsk_vec3 zab_transform_point(zanim_trs transform, zsk_vec3 point);
zsk_vec3 zab_transform_normal(zanim_trs transform, zsk_vec3 normal);

bool zab_import_geometry(zab_template *, const struct zassetio_gltf_scene *,
                         zab_import_scratch *);
bool zab_import_textures(zab_template *, const struct zassetio_gltf_scene *,
                         zab_import_scratch *);
bool zab_import_animations(zab_template *, const struct zassetio_gltf_scene *,
                           zab_import_scratch *);
bool zab_sample_track(const zab_template *, const zab_track *, float time, float *out);
bool zab_apply_track(zanim_trs *, uint32_t path, const float *value);
bool zab_sha3_256(const uint8_t *bytes, size_t length, uint8_t out[32]);

#endif
