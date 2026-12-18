/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "zgtao/zgtao.h"

/* Both profiles use the same visibility kernel. */
#define KERNEL \
"vec3 pos(ivec2 p,ivec2 size){\n" \
"    float z=texelFetch(depthTex,p,0).r;\n" \
"    return vec3((vec2(p)+0.5-0.5*vec2(size))*z/focal,z);\n" \
"}\n" \
"float horizon(vec3 d,vec3 n){\n" \
"    float h=max(dot(d,n),0.0);\n" \
"    return min(h*h/max(dot(d,d),1e-30),1.0);\n" \
"}\n" \
"uint sectors(float area){\n" \
"    uint k=uint(area*32.0+0.5);\n" \
"    return k==32u ? 0xffffffffu : (1u<<k)-1u;\n" \
"}\n" \
"uint traceRay(ivec2 pixel,ivec2 size,vec3 p,vec3 n,vec3 t){\n" \
"    vec2 dir=t.xy-p.xy/p.z*t.z;\n" \
"    float len=length(dir);\n" \
"    if(len<1e-6) return 0u;\n" \
"    float reach=min(2.0*float(size.x+size.y),len*radius*focal/p.z);\n" \
"    uint mask=0u;\n" \
"    for(int i=0;i<12;i++){\n" \
"        float u=float(i)/11.0;\n" \
"        vec2 s=dir*((1.0+u*u*max(0.0,reach-1.0))/len);\n" \
"        ivec2 at=pixel+ivec2(sign(s)*floor(abs(s)+0.5));\n" \
"        if(any(lessThan(at,ivec2(0)))||any(greaterThanEqual(at,size))) break;\n" \
"        vec3 q=pos(at,size),d=q-p;\n" \
"        float dist=length(d);\n" \
"        if(q.z==0.0||dist>=radius) continue;\n" \
"        float fade=min(1.0,2.0*(1.0-dist/radius));\n" \
"        vec3 back=d+vec3(q.xy/q.z,1.0)*thickness;\n" \
"        float lo=horizon(back,n),hi=horizon(d,n);\n" \
"        mask|=sectors(lo+fade*(hi-lo))&~sectors(lo);\n" \
"    }\n" \
"    return mask;\n" \
"}\n" \
"vec4 integrate(ivec2 pixel,ivec2 size){\n" \
"    vec3 p=pos(pixel,size);\n" \
"    if(p.z==0.0) return vec4(0,0,-1,1);\n" \
"    vec3 n=normalize(texelFetch(normalTex,pixel,0).xyz);\n" \
"    vec3 axis=abs(n.z)>0.9?vec3(0,1,0):vec3(0,0,-1);\n" \
"    vec3 a=normalize(cross(n,axis)),b=cross(n,a),sum=vec3(0);\n" \
"    int count=0;\n" \
"    for(int i=0;i<16;i++){\n" \
"        float angle=6.28318530718*float(i)/16.0;\n" \
"        vec3 t=a*cos(angle)+b*sin(angle);\n" \
"        uint mask=traceRay(pixel,size,p,n,t);\n" \
"        for(int j=0;j<32;j++){\n" \
"            if((mask&(1u<<j))!=0u) continue;\n" \
"            float u=(float(j)+0.5)/32.0;\n" \
"            sum+=t*sqrt(1.0-u)+n*sqrt(u);\n" \
"            count++;\n" \
"        }\n" \
"    }\n" \
"    return vec4(count==0||count==512?n:normalize(sum),float(count)/512.0);\n" \
"}\n" \
""

const char zgtao_compute_450[] =
    "#version 450\n"
    "layout(local_size_x=8,local_size_y=8) in;\n"
    "layout(binding=0) uniform sampler2D depthTex;\n"
    "layout(binding=1) uniform sampler2D normalTex;\n"
    "layout(std140,binding=2) uniform Config {float focal,radius,thickness;};\n"
    "layout(rgba16f,binding=3) writeonly uniform image2D result;\n"
    KERNEL
    "void main(){\n"
    "    ivec2 p=ivec2(gl_GlobalInvocationID.xy),size=textureSize(depthTex,0);\n"
    "    if(all(lessThan(p,size))) imageStore(result,p,integrate(p,size));\n"
    "}\n";

const char zgtao_fragment_330[] =
    "#version 330 core\n"
    "uniform sampler2D depthTex,normalTex;\n"
    "uniform float focal,radius,thickness;\n"
    "layout(location=0) out vec4 result;\n"
    KERNEL
    "void main(){result=integrate(ivec2(gl_FragCoord.xy),textureSize(depthTex,0));}\n";
