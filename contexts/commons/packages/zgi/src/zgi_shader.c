/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * Adapted from https://github.com/nim442/cdmx-eagle (MIT, Copyright (c) 2026 nim442)
 * 94d5096d864e3847968b1efdf0bc9f74d928d27a, src/native/transport.js and
 * src/native/shaders/{nearby,gather,injection}.wgsl. See LICENSE. */
#include "zgi/zgi.h"

/* Same linear indexing and ping-pong recurrence as zgi_near. */
#define NEAR_PASS \
    "uniform usamplerBuffer hits;\n" \
    "uniform samplerBuffer axis, emission, albedo;\n" \
    "uniform sampler2D previous;\n" \
    "uniform ivec3 stride;\n" \
    "uniform int count, width;\n" \
    "uniform bool seed;\n" \
    "vec3 gatherCell(int i) {\n" \
    "    vec3 e = texelFetch(emission,i).rgb;\n" \
    "    if (seed) return e;\n" \
    "    vec3 n = texelFetch(axis,i).rgb, flux = vec3(0);\n" \
    "    for (int d=0; d<6; ++d) {\n" \
    "        uint hit = texelFetch(hits,6*i+d).r;\n" \
    "        if (hit >= uint(count)) continue;\n" \
    "        int j = int(hit), a = d/2;\n" \
    "        float s = (d&1)==0 ? 1.0 : -1.0;\n" \
    "        float w = max(0.0,s*n[a])*max(0.0,-s*texelFetch(axis,j)[a]);\n" \
    "        float r = float(abs(i-j))/float(stride[a]);\n" \
    "        ivec2 uv = ivec2(j%width,j/width);\n" \
    "        flux += texelFetch(previous,uv,0).rgb*(w/max(1.0,r*r));\n" \
    "    }\n" \
    "    return e + texelFetch(albedo,i).rgb*flux;\n" \
    "}\n"

const char zgi_near_frag330[] =
    "#version 330 core\n"
    NEAR_PASS
    "layout(location=0) out vec4 light;\n"
    "void main() {\n"
    "    ivec2 p = ivec2(gl_FragCoord.xy);\n"
    "    int i = p.x + width*p.y;\n"
    "    if (i >= count) discard;\n"
    "    light = vec4(gatherCell(i),1);\n"
    "}\n";

const char zgi_near_comp450[] =
    "#version 450 core\n"
    NEAR_PASS
    "layout(local_size_x=64) in;\n"
    "layout(rgba32f,binding=0) uniform writeonly image2D result;\n"
    "void main() {\n"
    "    int i = int(gl_GlobalInvocationID.x);\n"
    "    if (i >= count) return;\n"
    "    imageStore(result,ivec2(i%width,i/width),vec4(gatherCell(i),1));\n"
    "}\n";
