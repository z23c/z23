/* SPDX-License-Identifier: Apache-2.0 */
#ifndef ZGPU_DEFERRED_H
#define ZGPU_DEFERRED_H
#include "zgpu/zgpu.h"

enum { SHADOW, MATERIAL, DEPTH, PYRAMID, LIGHT, FOG, OUTPUT, DEBUG_VIEW };
enum { SHADOW_PASS, GEOMETRY, REDUCE_DEPTH, LIGHTING, VOLUMETRIC, TONE_MAP, DEBUG_PASS };

/* 1024-square targets. Fog stores integrated scattering and transmittance.
 * The final compute pass applies the ACES curve to the imported output. */
static const struct zgpu_graph deferred = {
    .pass_count = 7, .resource_count = 8,
    .resources = {
        [SHADOW] = {ZGPU_RES_SHADOW_MAP, 4u << 20, 65536, false, false, 0},
        [MATERIAL] = {ZGPU_RES_IMAGE_2D, 8u << 20, 65536, false, false, 0},
        [DEPTH] = {ZGPU_RES_DEPTH_STENCIL, 4u << 20, 65536, false, false, 0},
        [PYRAMID] = {ZGPU_RES_IMAGE_2D, 2u << 20, 4096, false, false, 0},
        [LIGHT] = {ZGPU_RES_IMAGE_2D, 8u << 20, 65536, false, false, 0},
        [FOG] = {ZGPU_RES_IMAGE_2D, 16u << 20, 65536, false, false, 0},
        [OUTPUT] = {ZGPU_RES_IMAGE_2D, 4u << 20, 65536, true, true, ZGPU_STATE_PRESENT},
        [DEBUG_VIEW] = {ZGPU_RES_BUFFER, 4096, 256, false, false, 0}
    },
    .passes = {
        [SHADOW_PASS] = {ZGPU_PASS_GRAPHICS, {[SHADOW] = ZGPU_STATE_DEPTH_WRITE}},
        [GEOMETRY] = {ZGPU_PASS_GRAPHICS, {[MATERIAL] = ZGPU_STATE_COLOR_ATTACHMENT,
                                           [DEPTH] = ZGPU_STATE_DEPTH_WRITE}},
        [REDUCE_DEPTH] = {ZGPU_PASS_COMPUTE, {[DEPTH] = ZGPU_STATE_SHADER_READ,
                                              [PYRAMID] = ZGPU_STATE_SHADER_WRITE}},
        [LIGHTING] = {ZGPU_PASS_COMPUTE, {[SHADOW] = ZGPU_STATE_SHADER_READ,
                                         [MATERIAL] = ZGPU_STATE_SHADER_READ,
                                         [PYRAMID] = ZGPU_STATE_SHADER_READ,
                                         [LIGHT] = ZGPU_STATE_SHADER_WRITE}},
        [VOLUMETRIC] = {ZGPU_PASS_COMPUTE, {[LIGHT] = ZGPU_STATE_SHADER_READ,
                                           [FOG] = ZGPU_STATE_SHADER_WRITE}},
        [TONE_MAP] = {ZGPU_PASS_COMPUTE, {[FOG] = ZGPU_STATE_SHADER_READ,
                                         [OUTPUT] = ZGPU_STATE_SHADER_WRITE}},
        [DEBUG_PASS] = {ZGPU_PASS_COMPUTE, {[SHADOW] = ZGPU_STATE_SHADER_READ,
                                           [DEBUG_VIEW] = ZGPU_STATE_SHADER_WRITE}}
    }
};
#endif
