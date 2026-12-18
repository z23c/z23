/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "zddgi/zddgi.h"
#define BODY \
"// SPDX-License-Identifier: Apache-2.0\n" \
"uniform sampler2DArray irradianceMap, momentMap;\n" \
"uniform vec4 offsets[8]; // xyz in world units, w active\n" \
"uniform float spacing;\n" \
"in vec3 cellPosition, surfaceNormal;\n" \
"out vec4 indirect;\n" \
"\n" \
"vec2 encodeOct(vec3 v) {\n" \
"    vec2 p=v.xy/dot(abs(v),vec3(1));\n" \
"    if(v.z<0.) p=(1.-abs(p.yx))*mix(vec2(-1),vec2(1),greaterThanEqual(p,vec2(0)));\n" \
"    return p*4.+3.5;\n" \
"}\n" \
"vec3 readTap(sampler2DArray tex,ivec2 t,int i) {\n" \
"    if(t.x<0 || t.x>7) t=ivec2(clamp(t.x,0,7),7-t.y);\n" \
"    if(t.y<0 || t.y>7) t=ivec2(7-t.x,clamp(t.y,0,7));\n" \
"    return texelFetch(tex,ivec3(t,i),0).rgb;\n" \
"}\n" \
"vec3 octSample(sampler2DArray tex,vec3 v,int i) {\n" \
"    vec2 p=encodeOct(v), f=fract(p);\n" \
"    ivec2 t=ivec2(floor(p));\n" \
"    vec3 a=mix(readTap(tex,t,i),readTap(tex,t+ivec2(1,0),i),f.x);\n" \
"    vec3 b=mix(readTap(tex,t+ivec2(0,1),i),readTap(tex,t+ivec2(1),i),f.x);\n" \
"    return mix(a,b,f.y);\n" \
"}\n" \
"float visibility(vec2 m,float d) {\n" \
"    if(d<=m.x) return 1.;\n" \
"    float v=max(m.y-m.x*m.x,0.);\n" \
"    float p=v>0.?v/(v+(d-m.x)*(d-m.x)):0.;\n" \
"    return p*p*p;\n" \
"}\n" \
"void main() {\n" \
"    vec3 t=cellPosition/spacing, n=normalize(surfaceNormal);\n" \
"    vec3 sum=vec3(0);\n" \
"    float total=0.;\n" \
"    for(int i=0;i<8;i++) {\n" \
"        if(offsets[i].w<=0.) continue;\n" \
"        vec3 corner=vec3(i&1,(i>>1)&1,i>>2);\n" \
"        vec3 a=mix(1.-t,t,corner);\n" \
"        vec3 d=cellPosition-spacing*corner-offsets[i].xyz;\n" \
"        float l=length(d);\n" \
"        vec3 dir=l>0.?d/l:n;\n" \
"        float wrap=l>0.?.5-.5*dot(n,dir):1.;\n" \
"        float w=a.x*a.y*a.z*(wrap*wrap+.02);\n" \
"        w*=visibility(octSample(momentMap,dir,i).xy,l);\n" \
"        sum+=w*octSample(irradianceMap,n,i);\n" \
"        total+=w;\n" \
"    }\n" \
"    indirect=vec4(total>1e-6?sum/total:vec3(0),1);\n" \
"}\n" \
""
const char zddgi_glsl330[] = "#version 330 core\n" BODY;
const char zddgi_glsl450[] = "#version 450 core\n" BODY;
