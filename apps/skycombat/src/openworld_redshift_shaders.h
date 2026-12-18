/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
/* Purpose: Redshift OpenGL 3.3 Core shader sources with live GLSL look hooks and GPU-optimized clouds/shadows/LOD. */
#ifndef SKY_COMBAT_OPENWORLD_REDSHIFT_SHADERS_H
#define SKY_COMBAT_OPENWORLD_REDSHIFT_SHADERS_H

#include <stdbool.h>
#include <stddef.h>
#include <string.h>

/* Join with the array element count. Chunks also work directly with glShaderSource. */
static inline bool rs_join_chunks(const char *const *chunks, size_t count,
                                  char *out, size_t cap)
{
    if (chunks == NULL || out == NULL || cap == 0) return false;
    size_t pos = 0;
    for (size_t i = 0; i < count; ++i) {
        if (chunks[i] == NULL) return false;
        size_t len = strlen(chunks[i]);
        if (len >= cap - pos) return false;
        memcpy(out + pos, chunks[i], len);
        pos += len;
    }
    out[pos] = '\0';
    return true;
}

/* Render contract:
 * - Mesh attributes: pos(0), normal(1), UV(2), instance mat4(3..6), linear RGBA(7).
 * - Linear RGB HDR pipeline; uSunDir points towards the sun; uShadowMap0/1 are depth maps.
 * - Fullscreen sky/post use empty VAO glDrawArrays(GL_TRIANGLES, 0, 3).
 * - VFX uses depth-sorted quads with premultiplied ONE, ONE_MINUS_SRC_ALPHA blending.
 * - All string chunks stay strictly <= 3,800 bytes for ISO C -Woverlength-strings compliance.
 */

#define RS_LIVE_LOOK_DEFAULT_HOOK \
    "void rs_live_look_sky(inout vec3 sunColor, inout vec3 skyZenith,\n" \
    "                      inout vec3 skyHorizon, inout float cloudDensity,\n" \
    "                      inout float cloudShadowStrength, float timeSec) {\n" \
    "    sunColor *= vec3(1.0); skyZenith *= vec3(1.0); skyHorizon *= vec3(1.0);\n" \
    "    cloudDensity *= 1.0; cloudShadowStrength *= 1.0;\n" \
    "    if (timeSec < -1.0) sunColor = vec3(1.0);\n" \
    "}\n" \
    "void rs_live_look_material(int matClass, inout vec3 albedo,\n" \
    "                           inout float metallic, inout float roughness,\n" \
    "                           inout vec3 sunTint, float timeSec) {\n" \
    "    if (matClass == 0) albedo *= vec3(1.0);\n" \
    "    metallic *= 1.0; roughness *= 1.0; sunTint *= vec3(1.0);\n" \
    "    if (timeSec < -1.0) sunTint = vec3(1.0);\n" \
    "}\n"

static const char *const k_rs_shadow_vs[] = {
    "#version 330 core\n"
    "layout(location=0) in vec3 aPos; layout(location=3) in mat4 aInstance;\n"
    "uniform mat4 uModel, uLightVP; uniform int uInstanced;\n"
    "void main() { mat4 m = uInstanced == 1 ? uModel * aInstance : uModel; gl_Position = uLightVP * m * vec4(aPos, 1.0); }\n"
};
static const char *const k_rs_shadow_fs[] = { "#version 330 core\nvoid main() {}\n" };

static const char *const k_rs_pbr_vs[] = {
    "#version 330 core\n"
    "layout(location=0) in vec3 aPos; layout(location=1) in vec3 aNorm; layout(location=2) in vec2 aUV;\n"
    "layout(location=3) in mat4 aInstance; layout(location=7) in vec4 aColor;\n"
    "uniform mat4 uModel, uViewProj, uLightVP0, uLightVP1; uniform int uInstanced;\n"
    "out vec3 vWorld, vNormal; out vec2 vUV; out vec4 vLight0, vLight1, vColor;\n"
    "out float vLocalHeight; flat out float vInstanceTint;\n"
    "void main() {\n"
    "    mat4 model = uInstanced == 1 ? uModel * aInstance : uModel;\n"
    "    vec4 p = model * vec4(aPos, 1.0); vWorld = p.xyz;\n"
    "    vNormal = transpose(inverse(mat3(model))) * aNorm;\n"
    "    vUV = aUV; vColor = aColor; vLocalHeight = aPos.y; vLight0 = uLightVP0 * p; vLight1 = uLightVP1 * p;\n"
    "    vInstanceTint = uInstanced == 1 ? fract(sin(dot(aInstance[3].xz, vec2(12.9898, 78.233))) * 43758.5453) : 0.5;\n"
    "    gl_Position = uViewProj * p;\n"
    "}\n"
};

#define RS_PBR_FS_HEAD_0 \
    "#version 330 core\n" \
    "in vec3 vWorld, vNormal; in vec2 vUV; in vec4 vLight0, vLight1, vColor;\n" \
    "in float vLocalHeight; flat in float vInstanceTint;\n" \
    "layout(location=0) out vec4 fragColor;\n" \
    "uniform vec3 uCameraPos, uSunDir, uSunColor, uHeroPos, uPointLightPos, uPointLightColor;\n" \
    "uniform vec4 uBaseColor;\n" \
    "uniform float uMetallic, uRoughness, uTime, uFutureEra, uHazeScale, uSunWarmth;\n" \
    "uniform int uMatClass, uHasBaseTex, uHasMrTex, uHasNormTex, uBaseTexEncoded, uPbrAlphaBlend;\n" \
    "uniform sampler2D uBaseTex, uMrTex, uNormTex, uShadowMap0, uShadowMap1;\n" \
    "const float PI = 3.14159265;\n" \
    "const int PAINT=0, CANVAS=1, BRASS=2, WOOD=3, LEATHER=4, SKIN=5, VISOR=6, TEXTILE=7, WIRE=8;\n" \
    "const int TERRAIN=9, STONE=10, FOLIAGE=11, TOWER=12, EMISSIVE=13, PROP_BLUR=14, RING_GATE=15, GLASS=16;\n"

#define RS_PBR_FS_BODY_0 \
    "float hash(vec2 p) { vec3 v = fract(p.xyx*0.1031); v += dot(v, v.yzx+33.33); return fract((v.x+v.y)*v.z); }\n" \
    "vec4 hash24(vec4 x, vec4 y) {\n" \
    "    vec4 px = fract(x*0.1031), py = fract(y*0.1031), pz = px;\n" \
    "    vec4 d = px*(py+33.33) + py*(pz+33.33) + pz*(px+33.33);\n" \
    "    px += d; py += d; pz += d; return fract((px+py)*pz);\n" \
    "}\n" \
    "float vnoise2(vec2 p) {\n" \
    "    vec2 i = floor(p), f = fract(p); f = f*f*(3.0 - 2.0*f);\n" \
    "    vec4 h = hash24(i.x + vec4(0.0,1.0,0.0,1.0), i.y + vec4(0.0,0.0,1.0,1.0));\n" \
    "    return mix(mix(h.x, h.y, f.x), mix(h.z, h.w, f.x), f.y);\n" \
    "}\n" \
    "float vnoise3(vec3 p) {\n" \
    "    vec3 i = floor(p), f = fract(p); f = f*f*(3.0 - 2.0*f);\n" \
    "    vec2 a = i.xy + i.z*vec2(37.0, 19.0), b = a + vec2(37.0, 19.0);\n" \
    "    vec4 lo = hash24(a.x + vec4(0.0,1.0,0.0,1.0), a.y + vec4(0.0,0.0,1.0,1.0));\n" \
    "    vec4 hi = hash24(b.x + vec4(0.0,1.0,0.0,1.0), b.y + vec4(0.0,0.0,1.0,1.0));\n" \
    "    vec4 c = mix(lo, hi, f.z);\n" \
    "    return mix(mix(c.x, c.y, f.x), mix(c.z, c.w, f.x), f.y);\n" \
    "}\n" \
    "float cloudCover(vec2 xz, float time) {\n" \
    "    vec2 p = (xz - time*vec2(6.0, 2.0))*0.0029;\n" \
    "    float n = vnoise2(p)*0.72 + vnoise2(p*2.13+14.0)*0.28;\n" \
    "    return smoothstep(0.44, 0.68, n);\n" \
    "}\n" \
    "float cloudShadowFactor(vec2 xz, float time, vec3 sunDir, float densityMul, float strength) {\n" \
    "    vec2 proj = xz + sunDir.xz*(210.0/max(sunDir.y, 0.14));\n" \
    "    vec2 p = (proj - time*vec2(6.0, 2.0))*0.0022;\n" \
    "    float n = vnoise2(p)*0.68 + vnoise2(p*2.17 + vec2(11.3, 5.7))*0.32;\n" \
    "    float dapple = smoothstep(0.40, 0.72, n * clamp(densityMul, 0.0, 2.2));\n" \
    "    return mix(1.0, 1.0 - clamp(strength, 0.0, 0.65), dapple);\n" \
    "}\n" \
    "vec3 daylight(vec3 r, vec3 l, vec3 sunTint, vec3 zenCol, vec3 horCol, float cDens) {\n" \
    "    float w = clamp(uSunWarmth, -0.6, 1.2);\n" \
    "    float h = max(r.y, 0.0), sun = max(dot(r, l), 0.0);\n" \
    "    vec3 midSky = mix(horCol*vec3(0.45,0.62,0.88), zenCol*2.15, 0.56);\n" \
    "    vec3 sky = mix(horCol, midSky, smoothstep(0.0, 0.24, pow(h, 0.55)));\n" \
    "    sky = mix(sky, zenCol, smoothstep(0.18, 0.85, h));\n" \
    "    vec3 glowTint = mix(vec3(0.34,0.22,0.10), vec3(0.84,0.32,0.08), clamp(0.36+0.55*w,0.0,1.0))*sunTint;\n" \
    "    sky += glowTint*exp(-6.2*h)*(0.20 + 0.80*pow(sun, 4.5));\n" \
    "    vec2 atCloud = vWorld.xz + r.xz*(max(90.0, 240.0-vWorld.y)/max(h, 0.075));\n" \
    "    float cloud = clamp(cloudCover(atCloud, uTime)*cDens, 0.0, 1.0)*smoothstep(0.018, 0.20, h);\n" \
    "    float side = cloudCover(atCloud + l.xz*72.0, uTime);\n" \
    "    vec3 sunCloud = mix(vec3(1.48,1.46,1.38), vec3(1.72,1.16,0.68), clamp(0.36+0.55*w,0.0,1.0))*sunTint;\n" \
    "    vec3 cumulus = mix(mix(zenCol*2.2, vec3(0.20,0.31,0.50), 0.5), sunCloud, 1.0 - side*0.82);\n" \
    "    vec3 disc = mix(vec3(1.05,0.86,0.56), vec3(1.22,0.58,0.20), clamp(0.40+0.52*w,0.0,1.0))*sunTint;\n" \
    "    return mix(sky, cumulus, cloud) + disc*(0.42*pow(sun,20.0) + 9.5*pow(sun,1200.0))*(1.0 - 0.78*cloud);\n" \
    "}\n"

#define RS_PBR_FS_BODY_1 \
    "vec3 neonSkyline(vec3 r, float gloss) {\n" \
    "    float a = atan(r.x,r.z)*(1.0/(2.0*PI))+0.5;\n" \
    "    vec2 p = vec2(a*96.0,r.y), cell = vec2(mod(floor(p.x),96.0),0.0);\n" \
    "    float h = 0.035 + hash(cell)*0.34, lo = -0.31 + 0.08*hash(cell+12.0);\n" \
    "    float f = fract(p.x), aa = clamp(fwidth(p.x),0.018,0.26);\n" \
    "    float footprint = smoothstep(0.08-aa,0.08+aa,f)*(1.0-smoothstep(0.86-aa,0.86+aa,f));\n" \
    "    float tower = footprint*(1.0-smoothstep(h-gloss,h+gloss,p.y))*smoothstep(lo-0.03,lo,p.y);\n" \
    "    vec2 grid = vec2(f*4.0,p.y*74.0), pane = abs(fract(grid)-0.5);\n" \
    "    float window = (1.0-smoothstep(0.17,0.38,max(pane.x,pane.y)))*step(0.72,hash(floor(grid)+cell*11.0))\n" \
    "                 * (1.0-smoothstep(0.07,0.38,max(aa*4.0,fwidth(p.y)*74.0)));\n" \
    "    float crown = 1.0-smoothstep(0.005,0.014+gloss,abs(p.y-h+0.014));\n" \
    "    float seam = (1.0-smoothstep(0.023,0.07+aa,abs(f-0.72)))*step(0.47,hash(cell+9.0));\n" \
    "    vec3 neon = mix(vec3(0.06,1.55,2.85),vec3(3.4,1.35,0.18),step(0.67,hash(cell+2.0)));\n" \
    "    vec3 haze = mix(vec3(0.08,0.23,0.48),vec3(0.022,0.037,0.13),smoothstep(-0.13,0.52,r.y));\n" \
    "    return mix(haze,vec3(0.028,0.045,0.11)+neon*(crown+0.32*window+0.48*seam),tower);\n" \
    "}\n" \
    "mat3 cotangentFrame(vec3 n, vec3 dpdx, vec3 dpdy, vec2 duvdx, vec2 duvdy) {\n" \
    "    vec3 py = cross(dpdy,n), px = cross(n,dpdx);\n" \
    "    vec3 t = py*duvdx.x + px*duvdy.x, b = py*duvdx.y + px*duvdy.y;\n" \
    "    float s = inversesqrt(max(max(dot(t,t),dot(b,b)),1e-12));\n" \
    "    return mat3(t*s,b*s,n);\n" \
    "}\n" \
    "vec3 reliefNormal(vec3 n, vec3 dx, vec3 dy, float relief) {\n" \
    "    vec3 a = cross(dy,n), b = cross(n,dx);\n" \
    "    float det = dot(dx,a);\n" \
    "    vec3 grad = dFdx(relief)*a + dFdy(relief)*b;\n" \
    "    return normalize(n - sign(det)*grad/max(abs(det),1e-8));\n" \
    "}\n" \
    "vec2 stoneCoordinates(vec3 p, vec3 normal) {\n" \
    "    vec3 a = abs(normal);\n" \
    "    if (a.y > max(a.x,a.z)) return p.xz;\n" \
    "    return vec2(a.x > a.z ? p.z : p.x, p.y);\n" \
    "}\n" \
    "struct Material { vec3 base; float metal, rough, ao, relief, coat, anisotropy, transmission; vec3 nBump; };\n" \
    "float stitch(vec2 p) {\n" \
    "    float band = 1.0-smoothstep(0.012,0.052,abs(fract(p.x)-0.5));\n" \
    "    float knot = mix(0.42,1.0,smoothstep(0.16,0.52,fract(p.y*14.0)));\n" \
    "    return band*knot;\n" \
    "}\n"

#define RS_PBR_FS_BODY_2 \
    "void aircraftMaterial(inout Material m, vec3 n) {\n" \
    "    vec2 uv = vUV;\n" \
    "    if (uMatClass == CANVAS || uMatClass == TEXTILE) {\n" \
    "        float fw = length(fwidth(uv));\n" \
    "        float close = 1.0-smoothstep(0.002,0.018,fw);\n" \
    "        float warp = sin(uv.x*1820.0), weft = sin(uv.y*1580.0);\n" \
    "        float weave = warp*weft*(1.0-smoothstep(0.4,2.0,fw*260.0));\n" \
    "        float ribPhase = uv.x*62.83185;\n" \
    "        float rib = 0.5-0.5*cos(ribPhase);\n" \
    "        float ribTape = 1.0-smoothstep(0.018,0.085,abs(fract(uv.x*10.0)-0.5));\n" \
    "        float sewn = stitch(uv*vec2(10.0,4.5))*close;\n" \
    "        float pinked = sin(uv.y*420.0)*ribTape*close;\n" \
    "        float redCanvas = smoothstep(0.06,0.28,m.base.r - max(m.base.g,m.base.b));\n" \
    "        m.base *= mix(vec3(1.0), vec3(0.96,0.34,0.28), redCanvas*0.58);\n" \
    "        m.base *= 1.0 + 0.055*weave - 0.13*sewn - 0.075*rib + 0.05*ribTape + 0.018*pinked;\n" \
    "        m.metal = 0.0;\n" \
    "        m.relief = uMatClass == TEXTILE ? 0.0 : (0.00018*weave + 0.0018*sewn + 0.0058*rib + 0.0015*ribTape);\n" \
    "        m.rough = uMatClass == TEXTILE ? max(m.rough,0.92) : clamp(m.rough*0.82 + 0.05*sewn - 0.04*ribTape, 0.34, 0.58);\n" \
    "        m.coat = uMatClass == CANVAS ? 0.34*(1.0 - 0.35*sewn) : 0.0;\n" \
    "        m.ao *= 0.89 + 0.11*(1.0-rib) - 0.06*sewn;\n" \
    "        m.transmission = uMatClass == CANVAS ? 0.48*(0.68 + 0.32*(1.0-rib)) : 0.08;\n" \
    "    } else if (uMatClass == PAINT) {\n" \
    "        if (uRoughness > 0.72) {\n" \
    "            vec2 s = stoneCoordinates(vWorld, n)*vec2(2.4, 3.6);\n" \
    "            float tile = smoothstep(0.04,0.16,min(fract(s.x),fract(s.y)));\n" \
    "            float var = hash(floor(s));\n" \
    "            m.base *= (0.76 + 0.32*var)*(0.74 + 0.26*tile);\n" \
    "            m.relief = 0.014*tile*(1.0-smoothstep(0.08,0.4,length(fwidth(s))));\n" \
    "            m.rough = clamp(uRoughness, 0.78, 0.95); m.coat = 0.0;\n" \
    "        } else {\n" \
    "            vec2 p = uv*vec2(10.0, 6.5), panel = abs(fract(p)-0.5);\n" \
    "            float pixel = length(fwidth(p));\n" \
    "            float seam = (1.0-smoothstep(0.003,0.016+pixel,min(panel.x,panel.y)))*(1.0-smoothstep(0.01,0.11,pixel));\n" \
    "            vec2 rA = vec2((fract(p.x)-0.545)*18.0, (fract(p.y*16.0)-0.5)*2.0);\n" \
    "            vec2 rB = vec2((fract(p.x)-0.455)*18.0, (fract(p.y*16.0)-0.5)*2.0);\n" \
    "            float rivet = max(1.0-smoothstep(0.09,0.26,length(rA)), 1.0-smoothstep(0.09,0.26,length(rB)))\n" \
    "                        * (1.0-smoothstep(0.004,0.038,pixel));\n" \
    "            float panelVar = 0.96 + 0.08*hash(floor(p));\n" \
    "            float oil = vnoise2(uv*vec2(44.0,4.5)+vnoise2(p));\n" \
    "            float patina = smoothstep(0.56,0.92,0.62*oil+0.38*vnoise2(p*2.0));\n" \
    "            float isRed = smoothstep(0.05,0.28,m.base.r - max(m.base.g,m.base.b));\n" \
    "            float isBlue = smoothstep(0.05,0.28,m.base.b - max(m.base.r,m.base.g));\n" \
    "            m.base *= mix(vec3(1.0), vec3(0.92,0.26,0.22), isRed*0.72);\n" \
    "            m.base *= mix(vec3(1.0), vec3(0.48,0.78,1.16), isBlue*0.65);\n" \
    "            m.base *= panelVar*(1.0 - 0.38*seam - 0.11*patina);\n" \
    "            m.base = mix(m.base, vec3(0.62,0.60,0.56), 0.34*rivet);\n" \
    "            m.metal = clamp(m.metal + 0.24*rivet, 0.0, 1.0);\n" \
    "            m.relief = 0.0012*rivet - 0.0013*seam;\n" \
    "            m.rough = clamp(m.rough*0.60, 0.13, 0.27) + 0.11*patina + 0.08*seam - 0.04*rivet;\n" \
    "            m.coat = 0.98*(1.0 - 0.40*patina - 0.45*seam);\n" \
    "            m.ao *= 1.0 - 0.30*seam;\n" \
    "        }\n" \
    "    } else if (uMatClass == BRASS || uMatClass == RING_GATE) {\n"

#define RS_PBR_FS_BODY_3 \
    "        float resolved = 1.0-smoothstep(0.0006,0.003,fwidth(uv.x));\n" \
    "        float brush = (vnoise2(uv*vec2(640.0,8.0))-0.5)*resolved;\n" \
    "        float tarnish = smoothstep(0.62,0.92,vnoise2(uv*11.0));\n" \
    "        vec2 bp = uv*vec2(8.0,4.0); vec2 bPanel = abs(fract(bp)-0.5);\n" \
    "        float bSeam = (1.0-smoothstep(0.005,0.022,min(bPanel.x,bPanel.y)))*resolved;\n" \
    "        if (uMatClass == RING_GATE) {\n" \
    "            m.base = vec3(1.0, 0.72, 0.20);\n" \
    "            m.metal = 0.96; m.rough = 0.13 + 0.04*brush; m.coat = 0.65;\n" \
    "        } else {\n" \
    "            m.base = mix(m.base, vec3(0.96,0.68,0.23), 0.62)*mix(vec3(1.0), vec3(0.58,0.52,0.34), tarnish*0.42);\n" \
    "            m.base *= 1.0 - 0.22*bSeam;\n" \
    "            m.metal = 0.95; m.rough = 0.13 + 0.05*brush + 0.13*tarnish + 0.08*bSeam; m.coat = 0.42;\n" \
    "            m.relief = -0.0008*bSeam + 0.0002*brush;\n" \
    "        }\n" \
    "        m.base *= 1.0 + 0.16*brush; m.anisotropy = 0.28 + 0.36*resolved;\n" \
    "    } else if (uMatClass == WOOD) {\n" \
    "        if (uRoughness > 0.85) {\n" \
    "            vec2 b = vec2(atan(n.x,n.z)*3.2, vWorld.y*1.4);\n" \
    "            float bark = vnoise2(b*vec2(3.6,1.1))*0.65 + vnoise2(b*vec2(9.2,2.8))*0.35;\n" \
    "            float fissure = smoothstep(0.22,0.78,bark);\n" \
    "            m.base = mix(vec3(0.06,0.042,0.028), vec3(0.22,0.145,0.088), fissure);\n" \
    "            m.relief = 0.045*fissure*(1.0-smoothstep(0.05,0.30,length(fwidth(vWorld))));\n" \
    "            m.rough = 0.92; m.ao *= 0.62 + 0.38*fissure; m.coat = 0.0;\n" \
    "        } else {\n" \
    "            vec2 p = uv*vec2(22.0,4.2);\n" \
    "            float grain = 0.5+0.5*sin(9.5*p.x + 6.5*vnoise2(p*vec2(0.42,1.4)) + 2.2*vnoise2(p*3.0));\n" \
    "            float pores = vnoise2(uv*vec2(320.0,28.0)), figure = vnoise2(p*0.65);\n" \
    "            m.base = mix(m.base, mix(vec3(0.16,0.042,0.014), vec3(0.48,0.19,0.055), figure), 0.45);\n" \
    "            m.base *= mix(vec3(0.42,0.24,0.18), vec3(1.28,1.02,0.74), 0.56*grain+0.44*figure);\n" \
    "            m.rough = 0.22 + 0.10*pores; m.relief = 0.0008*(grain+0.35*pores); m.coat = 0.68;\n" \
    "        }\n" \
    "    } else if (uMatClass == LEATHER) {\n" \
    "        if (uHasBaseTex != 0 && uBaseTexEncoded == 0) {\n" \
    "            float goldMask = smoothstep(0.18, 0.45, m.base.r - m.base.b) * smoothstep(0.12, 0.34, m.base.g);\n" \
    "            float faceMask = smoothstep(0.42, 0.72, m.base.r) * smoothstep(0.38, 0.68, m.base.g);\n" \
    "            float darkDial = 1.0 - smoothstep(0.04, 0.14, dot(m.base, vec3(0.333)));\n" \
    "            m.metal = mix(0.06, 0.88, goldMask);\n" \
    "            m.rough = mix(0.32, 0.15, max(goldMask, max(faceMask, darkDial)));\n" \
    "            m.coat = mix(0.38, 0.90, max(faceMask, darkDial)) + 0.35*goldMask;\n" \
    "        } else {\n" \
    "            vec2 p = uv*145.0; float pores = smoothstep(0.16,0.66,vnoise2(p + vnoise2(p*0.64)*0.9));\n" \
    "            float thread = stitch(uv*vec2(4.0,5.0))*(1.0-smoothstep(0.003,0.015,length(fwidth(uv))));\n" \
    "            m.base = mix(mix(m.base,vec3(0.18,0.062,0.022),0.38)*(0.70+0.40*pores),vec3(0.58,0.36,0.16),0.65*thread);\n" \
    "            m.relief = 0.0009*pores+0.0014*thread; m.rough = max(m.rough,0.44)+0.14*(1.0-pores); m.coat = 0.18;\n" \
    "        }\n" \
    "    } else if (uMatClass == SKIN) { m.transmission = 0.23; m.rough = max(m.rough,0.28); }\n" \
    "    else if (uMatClass == WIRE) { m.metal = max(m.metal,0.52); m.rough = min(m.rough,0.38); }\n" \
    "}\n"

#define RS_PBR_FS_BODY_4 \
    "float stoneHeight(vec2 s, float microFade, out float mortarOut, out float blockOut, out float gritOut) {\n" \
    "    vec2 p = s/vec2(1.48, 0.64);\n" \
    "    float row = floor(p.y);\n" \
    "    p.x += 0.5*mod(row, 2.0) + 0.18*(hash(vec2(row, 7.1)) - 0.5);\n" \
    "    vec2 cell = floor(p), fr = fract(p);\n" \
    "    float blk = hash(cell);\n" \
    "    vec2 margin = min(fr, 1.0 - fr)*vec2(1.48, 0.64);\n" \
    "    float chip = microFade > 0.01 ? ((vnoise2(s*14.0) - 0.5)*0.036*microFade) : 0.0;\n" \
    "    float edge = min(margin.x, margin.y) + chip;\n" \
    "    float fw = min(length(fwidth(s)), 0.065);\n" \
    "    float mortar = smoothstep(0.020, 0.068 + fw, edge);\n" \
    "    float bevel = smoothstep(0.045, 0.155, edge);\n" \
    "    float grit = microFade > 0.01 ? mix(0.5, vnoise2(s*17.0)*0.68 + vnoise2(s*43.0)*0.32, microFade) : 0.5;\n" \
    "    mortarOut = mortar; blockOut = blk; gritOut = grit;\n" \
    "    return mortar*(0.62 + 0.38*bevel) + 0.16*grit*mortar + 0.14*(blk - 0.5)*mortar;\n" \
    "}\n" \
    "void stoneMaterial(inout Material m, vec3 n, float dist) {\n" \
    "    bool flatChalk = abs(n.y) > 0.92 && vWorld.y < 3.0 && dot(m.base, vec3(1.0)) > 2.0;\n" \
    "    if (flatChalk) { m.rough = 0.92; return; }\n" \
    "    vec2 s = stoneCoordinates(vWorld, n);\n" \
    "    float lod = 1.0 - smoothstep(260.0, 420.0, dist);\n" \
    "    float mortar, blk, grit;\n" \
    "    float h0 = stoneHeight(s, lod, mortar, blk, grit);\n" \
    "    if (dist < 220.0) {\n" \
    "        float distFade = (1.0 - smoothstep(0.06, 0.42, length(fwidth(s))))*(1.0 - smoothstep(140.0, 220.0, dist));\n" \
    "        if (distFade > 0.01) {\n" \
    "            float m1, b1, g1, eps = 0.032;\n" \
    "            float hx = stoneHeight(s + vec2(eps, 0.0), lod, m1, b1, g1);\n" \
    "            float hy = stoneHeight(s + vec2(0.0, eps), lod, m1, b1, g1);\n" \
    "            vec3 a = abs(n);\n" \
    "            vec3 tAxis = a.y > max(a.x,a.z) ? vec3(1,0,0) : (a.x > a.z ? vec3(0,0,1) : vec3(1,0,0));\n" \
    "            vec3 bAxis = a.y > max(a.x,a.z) ? vec3(0,0,1) : vec3(0,1,0);\n" \
    "            vec2 dH = clamp(vec2(hx - h0, hy - h0) / eps, vec2(-4.5), vec2(4.5));\n" \
    "            vec3 rawB = -(tAxis*dH.x + bAxis*dH.y)*(0.16*distFade);\n" \
    "            m.nBump = rawB - n*dot(rawB, n);\n" \
    "        }\n" \
    "    }\n" \
    "    float stain = vnoise2(s*0.28), streak = vnoise2(vec2(s.x*0.52, s.y*0.075));\n" \
    "    vec3 sandA = vec3(0.62, 0.46, 0.28), sandB = vec3(0.46, 0.38, 0.27), sandC = vec3(0.74, 0.56, 0.34);\n" \
    "    vec3 blockTint = mix(mix(sandB, sandA, smoothstep(0.15, 0.65, blk)), sandC, smoothstep(0.65, 0.96, blk));\n" \
    "    vec3 stoneCol = mix(m.base*(0.72 + 0.42*blk), blockTint*(0.82 + 0.34*blk), 0.46);\n" \
    "    stoneCol *= (0.82 + 0.28*grit)*mix(vec3(0.76,0.74,0.68), vec3(1.08,1.00,0.88), stain);\n" \
    "    stoneCol *= 0.80 + 0.20*smoothstep(0.20, 0.78, streak);\n" \
    "    vec3 mortarCol = m.base*vec3(0.28, 0.26, 0.22)*(0.75 + 0.35*grit);\n" \
    "    vec3 col = mix(mortarCol, stoneCol, mortar);\n" \
    "    float waterZone = 1.0 - smoothstep(0.4, 8.0, vWorld.y);\n" \
    "    float wetLine = 1.0 - smoothstep(0.2, 2.6, vWorld.y);\n" \
    "    float mossNoise = vnoise2(vWorld.xz*0.45 + vWorld.y*0.35)*(0.65 + 0.35*(1.0-lod)) + (lod > 0.01 ? vnoise2(s*2.2)*0.35*lod : 0.0);\n" \
    "    float moss = clamp((waterZone*0.92 + (1.0-mortar)*0.35 + max(n.y,0.0)*0.22)*smoothstep(0.32, 0.72, mossNoise), 0.0, 0.85);\n" \
    "    col = mix(col, vec3(0.055, 0.095, 0.032)*(0.65 + 0.6*grit), moss);\n" \
    "    col *= mix(1.0, 0.42, wetLine*(0.72 + 0.28*grit));\n" \
    "    float vault = smoothstep(0.08, 0.78, -n.y);\n" \
    "    float crownSoot = vault*(0.45 + 0.55*smoothstep(16.0, 32.0, vWorld.y))*(0.65 + 0.35*stain);\n" \
    "    col = mix(col, vec3(0.05, 0.044, 0.038), crownSoot*0.62);\n" \
    "    m.base = col;\n" \
    "    m.relief = (0.042*h0)*lod*(1.0-smoothstep(0.04,0.22,length(fwidth(s))));\n" \
    "    m.ao = mix(0.40, 1.0, mortar)*(1.0 - 0.32*vault)*(1.0 - 0.18*waterZone);\n" \
    "    m.rough = mix(clamp(0.70 + 0.20*grit + 0.10*moss + 0.08*(1.0-mortar), 0.66, 0.98), 0.24, wetLine);\n" \
    "}\n"

#define RS_PBR_FS_BODY_5 \
    "float leafField(vec3 p) {\n" \
    "    return vnoise3(p*1.15)*0.62 + vnoise3(p*3.35 + vec3(7.3,2.1,4.7))*0.38;\n" \
    "}\n" \
    "void foliageMaterial(inout Material m, vec3 n, float dist) {\n" \
    "    bool isStrip = vLocalHeight < 0.8 && n.y > 0.92;\n" \
    "    if (isStrip) {\n" \
    "        vec2 p = vWorld.xz;\n" \
    "        float g1 = vnoise2(p*0.18), g2 = dist < 340.0 ? vnoise2(p*2.6) : 0.5;\n" \
    "        m.base = mix(vec3(0.055,0.14,0.032), vec3(0.14,0.23,0.048), 0.58*g1+0.42*g2);\n" \
    "        m.rough = 0.88; m.relief = 0.035*g2*(1.0-smoothstep(0.12,0.85,length(fwidth(p))));\n" \
    "        return;\n" \
    "    }\n" \
    "    vec3 wp = vWorld;\n" \
    "    float lod = 1.0 - smoothstep(210.0, 340.0, dist);\n" \
    "    float c0 = dist < 340.0 ? leafField(wp) : vnoise3(wp*1.15);\n" \
    "    float detailFade = (1.0 - smoothstep(0.08, 0.95, length(fwidth(wp))))*lod;\n" \
    "    float fineLeaf = 0.5;\n" \
    "    if (dist < 260.0) {\n" \
    "        float bumpFade = 1.0 - smoothstep(150.0, 260.0, dist);\n" \
    "        float eps = 0.14;\n" \
    "        vec3 grad = clamp(vec3(leafField(wp + vec3(eps,0,0)) - c0,\n" \
    "                               leafField(wp + vec3(0,eps,0)) - c0,\n" \
    "                               leafField(wp + vec3(0,0,eps)) - c0) / eps, vec3(-1.8), vec3(1.8));\n" \
    "        m.nBump = (grad - n*dot(grad, n)) * (mix(0.24, 0.56, detailFade)*bumpFade);\n" \
    "        if (dist < 140.0) fineLeaf = mix(0.5, vnoise3(wp*12.5), 1.0 - smoothstep(75.0, 140.0, dist));\n" \
    "    }\n" \
    "    float bough = 0.5 + 0.35*(c0 - 0.5);\n" \
    "    float crown = smoothstep(2.4, 8.6, vLocalHeight);\n" \
    "    float sunFace = smoothstep(-0.35, 0.85, dot(normalize(n + m.nBump*0.8), normalize(uSunDir)));\n" \
    "    float canopyDepth = clamp(0.42*c0 + 0.20*bough + 0.24*crown + 0.14*smoothstep(-0.6,0.7,n.y), 0.0, 1.0);\n" \
    "    float sp = vInstanceTint;\n" \
    "    vec3 deepCore = mix(vec3(0.012,0.044,0.024), vec3(0.020,0.060,0.018), sp);\n" \
    "    vec3 midLeaf = mix(vec3(0.032,0.118,0.028), vec3(0.058,0.142,0.030), smoothstep(0.15, 0.85, sp));\n" \
    "    vec3 sunTips = mix(vec3(0.105,0.188,0.036), vec3(0.155,0.182,0.038), smoothstep(0.74, 0.98, sp));\n" \
    "    if (uBaseColor.r < 0.14) {\n" \
    "        deepCore = vec3(0.008,0.034,0.022); midLeaf = vec3(0.022,0.082,0.036); sunTips = vec3(0.052,0.125,0.048);\n" \
    "    }\n" \
    "    vec3 col = mix(deepCore, midLeaf, smoothstep(0.20, 0.66, canopyDepth));\n" \
    "    float tipMask = smoothstep(0.50, 0.94, 0.42*c0 + 0.36*sunFace + 0.20*crown + 0.08*fineLeaf);\n" \
    "    col = mix(col, sunTips, tipMask*0.64);\n" \
    "    col *= 0.84 + 0.32*mix(0.5, fineLeaf, detailFade);\n" \
    "    m.base = col; m.metal = 0.0;\n" \
    "    m.relief = (0.11*c0 + 0.045*fineLeaf)*detailFade;\n" \
    "    m.rough = clamp(0.64 + 0.24*(1.0 - c0) - 0.08*sunFace, 0.52, 0.88);\n" \
    "    float underOcc = smoothstep(-0.82, 0.45, n.y);\n" \
    "    m.ao = mix(0.20, 0.96, crown*0.52 + underOcc*0.48) * mix(0.54, 1.0, smoothstep(0.18, 0.72, c0));\n" \
    "    m.transmission = mix(0.10, 0.32, crown*0.6 + tipMask*0.4);\n" \
    "}\n"

#define RS_PBR_FS_BODY_6 \
    "void worldMaterial(inout Material m, vec3 n, float dist) {\n" \
    "    if (uMatClass == TERRAIN) {\n" \
    "        vec2 p = vWorld.xz;\n" \
    "        float fw = length(fwidth(p));\n" \
    "        float lod = 1.0 - smoothstep(260.0, 420.0, dist);\n" \
    "        float macro = vnoise2(p*0.018), mid = vnoise2(p*0.095);\n" \
    "        float grass = 0.5, micro = 0.5;\n" \
    "        if (dist < 420.0) {\n" \
    "            grass = vnoise2(p*1.85)*0.64 + vnoise2(p*5.4)*0.36;\n" \
    "            if (dist < 160.0) micro = mix(0.5, vnoise2(p*16.0), 1.0 - smoothstep(90.0, 160.0, dist));\n" \
    "        }\n" \
    "        float furrow = sin(dot(p, vec2(1.85, 0.44)) + 2.4*mid);\n" \
    "        float detail = (1.0 - smoothstep(0.18, 1.8, fw))*lod;\n" \
    "        float close = (1.0 - smoothstep(0.05, 0.55, fw))*lod;\n" \
    "        float meadow = smoothstep(0.18, 0.82, macro);\n" \
    "        vec3 lush = mix(vec3(0.74, 0.98, 0.62), vec3(1.08, 0.98, 0.70), meadow);\n" \
    "        m.base *= lush * (0.80 + 0.34*mid) * (1.0 + detail*(0.24*(grass-0.5) + 0.055*furrow) + close*0.14*(micro-0.5));\n" \
    "        float slope = 1.0 - smoothstep(0.72, 0.92, n.y);\n" \
    "        float rockN = vnoise2(p*0.38)*0.62 + (lod > 0.01 ? vnoise2(p*1.45 + vWorld.y*0.8)*0.38*lod : 0.19);\n" \
    "        vec3 rockCol = mix(vec3(0.14,0.135,0.12), vec3(0.32,0.29,0.24), rockN);\n" \
    "        m.base = mix(m.base, rockCol, slope*0.82);\n" \
    "        float verge = 1.0 - smoothstep(0.15, 2.4, vWorld.y);\n" \
    "        m.base = mix(m.base, vec3(0.085,0.11,0.048)*(0.75 + 0.45*grass), verge*0.52);\n" \
    "        if (dist < 320.0 && detail > 0.02) {\n" \
    "            float eps = 0.25;\n" \
    "            float gx = vnoise2((p+vec2(eps,0))*1.85) - vnoise2((p-vec2(eps,0))*1.85);\n" \
    "            float gz = vnoise2((p+vec2(0,eps))*1.85) - vnoise2((p-vec2(0,eps))*1.85);\n" \
    "            m.nBump = vec3(-gx, 0.0, -gz) * (mix(0.24, 0.58, slope) * detail);\n" \
    "        }\n" \
    "        m.relief = detail*(0.055*grass + 0.016*furrow) + close*0.022*micro;\n" \
    "        m.rough = mix(0.88 - 0.08*verge, 0.76, slope);\n" \
    "    } else if (uMatClass == STONE) stoneMaterial(m, n, dist);\n" \
    "    else if (uMatClass == FOLIAGE) foliageMaterial(m, n, dist);\n" \
    "}\n" \
    "float towerMaterial(inout Material m, vec3 n) {\n" \
    "    vec2 p = stoneCoordinates(vWorld,n)*vec2(0.55,0.31), f = fract(p);\n" \
    "    vec2 aa = clamp(fwidth(p),vec2(0.012),vec2(0.22));\n" \
    "    float pane = smoothstep(0.11-aa.x,0.11+aa.x,min(f.x,1.0-f.x))*smoothstep(0.19-aa.y,0.19+aa.y,min(f.y,1.0-f.y));\n" \
    "    vec2 cell = floor(p), key = floor(vWorld.xz*0.031);\n" \
    "    float offices = hash(floor(cell/vec2(4.0,3.0))+key);\n" \
    "    float lit = step(mix(0.97,0.48,smoothstep(0.54,0.92,offices)),hash(cell+key));\n" \
    "    m.base *= mix(vec3(0.48,0.52,0.58),vec3(1.15,1.20,1.34),pane);\n" \
    "    m.rough = mix(0.40,0.19,pane); m.metal = mix(0.71,0.88,pane);\n" \
    "    return 0.53*pane*lit*(1.0-smoothstep(0.10,0.65,length(fwidth(p))))*smoothstep(0.0,0.35,1.0-abs(n.y));\n" \
    "}\n" \
    "void sceneHaze(float distanceToCamera, float era, vec3 liveHorizon, out vec3 air, out float fog) {\n" \
    "    float hazeMul = max(uHazeScale > 0.01 ? uHazeScale : 1.0, 0.2);\n" \
    "    vec3 midpoint = (uCameraPos+vWorld)*0.5;\n" \
    "    float heightFog = exp(-max(midpoint.y, 0.0)*0.0068);\n" \
    "    float bank = vnoise2(midpoint.xz*0.006 + vec2(uTime*0.014, 0.0));\n" \
    "    float valleyLayer = 0.62 + 0.52*heightFog;\n" \
    "    float density = mix(0.00028*valleyLayer, 0.00064+heightFog*mix(0.00105,0.0024,bank), era)*hazeMul;\n" \
    "    vec3 dayAir = mix(liveHorizon*vec3(0.55,0.72,0.86), liveHorizon*vec3(0.84,0.86,0.90), 0.35 + 0.18*heightFog);\n" \
    "    vec3 nightAir = mix(vec3(0.032,0.054,0.17), vec3(0.062,0.14,0.33), bank);\n" \
    "    air = mix(dayAir, nightAir, era);\n" \
    "    float effDist = max(distanceToCamera - 28.0*(1.0-era), 0.0);\n" \
    "    fog = 1.0 - exp(-effDist*density);\n" \
    "}\n"

#define RS_PBR_FS_BODY_7 \
    "float pcf(sampler2D map, vec3 p, float bias, float spread) {\n" \
    "    vec2 texel = (1.0/vec2(textureSize(map,0))) * (spread * 1.35);\n" \
    "    float ang = 6.2831853*fract(52.9829189*fract(dot(gl_FragCoord.xy, vec2(0.06711056,0.00583715))));\n" \
    "    float s = sin(ang), c = cos(ang);\n" \
    "    mat2 rot = mat2(c, -s, s, c);\n" \
    "    const vec2 disk[4] = vec2[4](\n" \
    "        vec2(-0.613, 0.296), vec2(0.448, 0.659),\n" \
    "        vec2(0.721, -0.354), vec2(-0.342, -0.782)\n" \
    "    );\n" \
    "    float visible = 0.0;\n" \
    "    for (int i = 0; i < 4; ++i) {\n" \
    "        vec2 off = rot * (disk[i] * texel);\n" \
    "        visible += step(p.z - bias, textureLod(map, p.xy + off, 0.0).r);\n" \
    "    }\n" \
    "    return visible * 0.25;\n" \
    "}\n" \
    "float cascadeEdge(vec3 q) {\n" \
    "    vec3 margin = min(q,1.0-q);\n" \
    "    return smoothstep(0.0,0.065,min(margin.x,min(margin.y,margin.z)));\n" \
    "}\n" \
    "float shadowVisibility(float ndl, float distanceToCamera) {\n" \
    "    vec3 nearP = vLight0.xyz/max(abs(vLight0.w),1e-5)*0.5+0.5;\n" \
    "    vec3 farP = vLight1.xyz/max(abs(vLight1.w),1e-5)*0.5+0.5;\n" \
    "    float nearWeight = cascadeEdge(nearP)*(1.0-smoothstep(37.0,45.0,distanceToCamera));\n" \
    "    float farWeight = cascadeEdge(farP)*(1.0-smoothstep(600.0,650.0,distanceToCamera));\n" \
    "    float slope = 1.0-clamp(ndl,0.0,1.0), farLight = 1.0;\n" \
    "    if (farWeight > 0.0 && nearWeight < 1.0)\n" \
    "        farLight = mix(1.0, pcf(uShadowMap1, farP, 0.00045+0.0014*slope, 1.35), farWeight);\n" \
    "    if (nearWeight > 0.0)\n" \
    "        return mix(farLight, pcf(uShadowMap0, nearP, 0.00018+0.00058*slope, 0.92), nearWeight);\n" \
    "    return farLight;\n" \
    "}\n" \
    "float schlickWeight(float cosine) { float x = 1.0-clamp(cosine,0.0,1.0); return x*x*x*x*x; }\n" \
    "vec3 fresnel(vec3 f0, float hv) { return f0+(1.0-f0)*schlickWeight(hv); }\n" \
    "float distribution(float nh, float rough) {\n" \
    "    float a = rough*rough, a2 = a*a, d = nh*nh*(a2-1.0)+1.0;\n" \
    "    return a2/max(PI*d*d,1e-8);\n" \
    "}\n" \
    "float anisotropicGGX(vec3 h, vec3 n, vec3 t, float nh, float rough, float amount) {\n" \
    "    vec3 b = cross(n,t); float a = rough*rough;\n" \
    "    float ax = max(0.006,a*(1.0+amount)), ay = max(0.006,a*(1.0-amount));\n" \
    "    vec3 q = vec3(dot(t,h)/ax,dot(b,h)/ay,nh); float d = dot(q,q);\n" \
    "    return 1.0/max(PI*ax*ay*d*d,1e-8);\n" \
    "}\n" \
    "float geometry(float c, float k) { return c/max(c*(1.0-k)+k,1e-4); }\n" \
    "vec3 directLight(Material m, vec3 n, vec3 t, vec3 v, vec3 l, vec3 f0) {\n" \
    "    if (uMatClass == TEXTILE) return m.base*max(dot(n,l),0.0)/PI;\n" \
    "    vec3 h = normalize(v+l+n*1e-5);\n" \
    "    float nl = max(dot(n,l),0.0), nv = max(dot(n,v),0.001);\n" \
    "    float nh = max(dot(n,h),0.0), hv = max(dot(h,v),0.0);\n" \
    "    float k = (m.rough+1.0)*(m.rough+1.0)*0.125;\n" \
    "    float d = m.anisotropy > 0.0 ? anisotropicGGX(h,n,t,nh,m.rough,m.anisotropy) : distribution(nh,m.rough);\n" \
    "    vec3 f = fresnel(f0,hv);\n" \
    "    vec3 spec = f*d*geometry(nv,k)*geometry(nl,k)/max(4.0*nl*nv,0.001);\n" \
    "    float coatF = 0.04 + 0.96*schlickWeight(hv);\n" \
    "    float clear = m.coat*(distribution(nh,0.068)*0.38 + distribution(nh,0.22)*0.12)*coatF;\n" \
    "    vec3 diffuse = (1.0-f)*(1.0-m.metal)*m.base/PI;\n" \
    "    return (diffuse+spec+clear)*nl;\n" \
    "}\n"

#define RS_PBR_FS_BODY_8 \
    "vec3 shadingTangent(vec3 n, vec3 uvTangent) {\n" \
    "    vec3 axis = abs(n.y)>0.94 ? vec3(1,0,0) : vec3(0,1,0);\n" \
    "    vec3 t = uvTangent-n*dot(n,uvTangent);\n" \
    "    return normalize(dot(t,t)>1e-6 ? t : cross(axis,n));\n" \
    "}\n" \
    "vec4 transparentMesh(vec3 color, float alpha) {\n" \
    "    if (alpha < 0.01) discard;\n" \
    "    if (uPbrAlphaBlend == 0) {\n" \
    "        float thr = fract(52.9829189*fract(dot(gl_FragCoord.xy,vec2(0.06711056,0.00583715))));\n" \
    "        if (alpha <= thr) discard;\n" \
    "    }\n" \
    "    return vec4(color,alpha);\n" \
    "}\n" \
    "vec4 propBlur(vec3 n, float opacity) {\n" \
    "    vec2 p = vUV*2.0-1.0; float r = length(p);\n" \
    "    if (r <= 0.075 || r >= 1.0) discard;\n" \
    "    float theta = atan(p.y,p.x)-uTime*15.0+0.38*r*r;\n" \
    "    float arc = smoothstep(-0.78,0.86,cos(2.0*theta)), tip = smoothstep(0.82,0.92,r);\n" \
    "    float alpha = opacity*(0.065+0.19*arc+0.11*tip)*smoothstep(0.075,0.20,r)*(1.0-smoothstep(0.94,1.0,r));\n" \
    "    vec3 h = normalize(normalize(uCameraPos-vWorld)+normalize(uSunDir)+n*1e-5);\n" \
    "    float streak = pow(abs(cos(theta+0.48)),18.0)*pow(max(dot(n,h),0.0),9.0);\n" \
    "    vec3 blade = mix(vec3(0.112,0.034,0.014),vec3(0.94,0.54,0.12),tip);\n" \
    "    return transparentMesh(blade+0.26*uSunColor*streak,alpha);\n" \
    "}\n" \
    "int rsLookClass() {\n" \
    "    if ((uMatClass == PAINT && uRoughness <= 0.72) || (uMatClass == CANVAS && uRoughness < 0.85)) return 0;\n" \
    "    if (uMatClass == TERRAIN) return 1;\n" \
    "    if (uMatClass == STONE) return 2;\n" \
    "    if (uMatClass == FOLIAGE) return 3;\n" \
    "    if (uMatClass == BRASS || uMatClass == RING_GATE) return 4;\n" \
    "    return 5;\n" \
    "}\n" \
    "void main() {\n" \
    "    vec4 base = uBaseColor*vColor;\n" \
    "    if (uHasBaseTex != 0) {\n" \
    "        vec4 texel = texture(uBaseTex,vUV);\n" \
    "        if (uBaseTexEncoded != 0) texel.rgb = mix(texel.rgb/12.92,\n" \
    "            pow((texel.rgb+0.055)/1.055,vec3(2.4)),step(vec3(0.04045),texel.rgb));\n" \
    "        base *= texel;\n" \
    "    }\n" \
    "    float era = clamp(uFutureEra,0.0,1.0), warmth = clamp(uSunWarmth,-0.6,1.2);\n" \
    "    vec3 liveSkySun = vec3(1.0);\n" \
    "    vec3 liveZenith = mix(vec3(0.028,0.125,0.44), vec3(0.026,0.078,0.34), clamp(0.32+0.48*warmth,0.0,1.0));\n" \
    "    vec3 liveHorizon = mix(vec3(0.48,0.68,0.88), vec3(0.92,0.56,0.34), clamp(0.28+0.56*warmth,0.0,1.0));\n" \
    "    float liveCloudDens = 1.0, liveCloudShadow = 0.38;\n" \
    "    rs_live_look_sky(liveSkySun, liveZenith, liveHorizon, liveCloudDens, liveCloudShadow, uTime);\n" \
    "    vec3 toEye = uCameraPos-vWorld; float distanceToCamera = length(toEye);\n" \
    "    if (uMatClass == EMISSIVE) {\n" \
    "        if (base.a < 0.24) discard;\n" \
    "        vec3 air; float fog;\n" \
    "        sceneHaze(distanceToCamera, era, liveHorizon, air, fog);\n" \
    "        vec3 nE = normalize(vNormal); if (!gl_FrontFacing) nE = -nE;\n" \
    "        vec3 vE = toEye/max(distanceToCamera, 1e-4);\n" \
    "        float rimE = schlickWeight(max(dot(nE, vE), 0.0));\n" \
    "        vec3 glowCol = base.rgb * (0.95 + 0.85*rimE);\n" \
    "        fragColor = vec4(mix(glowCol, air, fog*0.42), base.a);\n" \
    "        return;\n" \
    "    }\n"

#define RS_PBR_FS_BODY_9 \
    "    Material m = Material(base.rgb,uMetallic,uRoughness,1.0,0.0,0.0,0.0,0.0,vec3(0.0));\n" \
    "    if (uHasMrTex != 0) { vec3 mr = texture(uMrTex,vUV).rgb; m.rough *= mr.g; m.metal *= mr.b; }\n" \
    "    vec3 dpdx = dFdx(vWorld), dpdy = dFdy(vWorld);\n" \
    "    vec3 n = normalize(vNormal); if (!gl_FrontFacing) n = -n;\n" \
    "    mat3 frame = cotangentFrame(n,dpdx,dpdy,dFdx(vUV),dFdy(vUV));\n" \
    "    if (uHasNormTex != 0) {\n" \
    "        vec3 bump = texture(uNormTex,vUV).xyz*2.0-1.0;\n" \
    "        n = normalize(frame*bump+1e-5*n);\n" \
    "    }\n" \
    "    if (uMatClass == PROP_BLUR) { fragColor = propBlur(n,base.a); return; }\n" \
    "    float windows = 0.0;\n" \
    "    if (uMatClass < TERRAIN || uMatClass == RING_GATE) aircraftMaterial(m, n);\n" \
    "    else if (uMatClass == TOWER) windows = towerMaterial(m, n);\n" \
    "    else worldMaterial(m, n, distanceToCamera);\n" \
    "    vec3 liveSunTint = vec3(1.0);\n" \
    "    rs_live_look_material(rsLookClass(), m.base, m.metal, m.rough, liveSunTint, uTime);\n" \
    "    if (dot(m.nBump, m.nBump) > 1e-8) n = normalize(n + m.nBump);\n" \
    "    if (abs(m.relief) > 1e-6) {\n" \
    "        vec3 bumpy = reliefNormal(n,dpdx,dpdy,m.relief);\n" \
    "        float reliefWeight = uMatClass == FOLIAGE ? 1.0-smoothstep(0.10,0.65,length(fwidth(vWorld))) : 1.0;\n" \
    "        n = normalize(mix(n,bumpy,reliefWeight));\n" \
    "    }\n" \
    "    m.rough = clamp(m.rough,0.065,1.0); m.metal = clamp(m.metal,0.0,1.0);\n" \
    "    vec3 v = toEye/max(distanceToCamera,1e-4), l = normalize(uSunDir), r = reflect(-v,n);\n" \
    "    vec3 f0 = mix(vec3(0.04),m.base,m.metal);\n" \
    "    vec3 environment = mix(vec3(0.28,0.40,0.56),vec3(0.14,0.20,0.44),era);\n" \
    "    if (uMatClass == GLASS) {\n" \
    "        float nvG = max(dot(n,v), 0.0), edge = schlickWeight(nvG);\n" \
    "        vec3 sky = era > 0.5 ? neonSkyline(r,0.010) : daylight(r,l,liveSkySun,liveZenith,liveHorizon,liveCloudDens);\n" \
    "        vec3 horizonBand = mix(vec3(0.08,0.12,0.16), sky, smoothstep(-0.18, 0.14, r.y));\n" \
    "        float glint = pow(max(dot(r,l),0.0),720.0), halo = pow(max(dot(r,l),0.0),72.0);\n" \
    "        vec3 tint = mix(vec3(0.09,0.24,0.32), vec3(0.18,0.32,0.40), edge);\n" \
    "        vec3 glass = mix(tint, horizonBand, 0.62+0.36*edge) + (0.36*glint + 0.055*halo)*uSunColor*liveSkySun;\n" \
    "        fragColor = transparentMesh(glass,base.a*clamp(0.16+0.76*edge+0.55*glint,0.0,1.0));\n" \
    "        return;\n" \
    "    }\n" \
    "    vec3 coatEnv = vec3(0.0);\n" \
    "    if (uMatClass == VISOR) {\n" \
    "        m.base = mix(m.base,vec3(1.0,0.72,0.16),0.75); f0 = m.base; m.rough = 0.07; m.metal = 1.0;\n" \
    "        environment = era > 0.5 ? neonSkyline(r,0.009)+vec3(0.24,0.17,0.05) : daylight(r,l,liveSkySun,liveZenith,liveHorizon,liveCloudDens);\n" \
    "    } else if (uMatClass == PAINT || uMatClass == RING_GATE || uMatClass == CANVAS || uMatClass == WOOD || (uMatClass == LEATHER && uHasBaseTex != 0 && uBaseTexEncoded == 0)) {\n" \
    "        vec3 groundBounce = mix(vec3(0.07,0.10,0.05), vec3(0.15,0.12,0.08), clamp(0.35+0.4*warmth,0.0,1.0));\n" \
    "        vec3 reflected = mix(groundBounce, daylight(r,l,liveSkySun,liveZenith,liveHorizon,liveCloudDens), smoothstep(-0.14,0.12,r.y));\n" \
    "        float reflAmt = (1.0-era)*(1.0 - 0.72*m.rough);\n" \
    "        environment = mix(environment, reflected, reflAmt);\n" \
    "        coatEnv = mix(reflected, neonSkyline(r,0.025), era);\n" \
    "    } else if (uMatClass == BRASS) {\n" \
    "        vec3 brassSky = era > 0.5 ? neonSkyline(r,0.025)\n" \
    "            : mix(vec3(0.16,0.12,0.06), daylight(r,l,liveSkySun,liveZenith,liveHorizon,liveCloudDens), smoothstep(-0.18,0.18,r.y));\n" \
    "        environment = mix(environment, brassSky, 0.92*(1.0-0.45*m.rough));\n" \
    "        coatEnv = brassSky;\n" \
    "    } else if (uMatClass == TOWER) {\n" \
    "        environment = neonSkyline(r,0.045);\n" \
    "    } else {\n" \
    "        environment *= mix(0.42,1.08,smoothstep(-0.24,0.40,r.y));\n" \
    "    }\n"

#define RS_PBR_FS_BODY_10 \
    "    float nv = max(dot(n,v),0.0), rimF = schlickWeight(nv);\n" \
    "    vec3 f = fresnel(f0,nv);\n" \
    "    if (uMatClass == TEXTILE) f = vec3(0.0);\n" \
    "    if (uMatClass == FOLIAGE) f *= 0.34;\n" \
    "    vec3 groundHemi = mix(vec3(0.065,0.072,0.045), vec3(0.10,0.08,0.055), clamp(0.3+0.5*warmth,0.0,1.0));\n" \
    "    vec3 skyHemi = mix(vec3(0.24,0.38,0.62), liveHorizon*0.72 + liveZenith*0.95, 0.45);\n" \
    "    vec3 hemi = mix(groundHemi, skyHemi, n.y*0.5+0.5);\n" \
    "    hemi *= mix(vec3(1.0+0.05*warmth, 1.0, 1.0-0.06*warmth), vec3(0.28,0.44,0.78), era);\n" \
    "    vec3 color = (m.base*hemi*(1.0-m.metal) + environment*f*(1.0-0.46*m.rough))*m.ao;\n" \
    "    float nl = dot(n,l);\n" \
    "    if (m.coat > 0.01) {\n" \
    "        float coatFres = 0.04 + 0.58*rimF;\n" \
    "        color += coatEnv*m.coat*coatFres*m.ao;\n" \
    "        if (uMatClass == PAINT) {\n" \
    "            vec3 rimTint = mix(vec3(0.68,0.82,1.02), vec3(1.12,0.78,0.48), clamp(0.42+0.48*warmth,0.0,1.0))*liveSkySun;\n" \
    "            color += rimTint*rimF*(0.10+0.18*max(nl*0.5+0.5,0.0))*(1.0-0.65*era)*m.ao;\n" \
    "        }\n" \
    "    }\n" \
    "    float shadow = shadowVisibility(nl, distanceToCamera);\n" \
    "    if (uMatClass == TERRAIN || uMatClass == FOLIAGE || uMatClass == STONE) {\n" \
    "        float cShadow = cloudShadowFactor(vWorld.xz, uTime, l, liveCloudDens, liveCloudShadow);\n" \
    "        shadow *= mix(1.0, cShadow, 1.0 - era);\n" \
    "    }\n" \
    "    vec3 t = shadingTangent(n,frame[0]);\n" \
    "    vec3 sunlight = directLight(m,n,t,v,l,f0);\n" \
    "    float wrap = clamp((nl+0.56)/1.56,0.0,1.0)-max(nl,0.0);\n" \
    "    float back = pow(max(dot(v,-l),0.0),2.6)*clamp(-nl+0.32,0.0,1.0);\n" \
    "    sunlight += m.base*vec3(1.0,0.64,0.30)*m.transmission*(0.72*wrap + 0.62*back);\n" \
    "    if (uMatClass == CANVAS)\n" \
    "        sunlight += m.base*vec3(0.40,0.24,0.11)*(0.38*wrap + 0.85*back);\n" \
    "    if (uMatClass == FOLIAGE)\n" \
    "        sunlight += vec3(0.38,0.44,0.055)*m.transmission*(1.35*back + 0.85*rimF*max(nl,0.0));\n" \
    "    if (uMatClass == RING_GATE) {\n" \
    "        float band = 0.5 + 0.5*sin(vUV.x*37.699 - uTime*6.0);\n" \
    "        float energy = pow(rimF, 0.62)*(1.85 + 0.95*band);\n" \
    "        color += mix(vec3(1.0,0.58,0.08), vec3(1.55,1.22,0.42), rimF)*(0.45 + 2.8*energy);\n" \
    "    }\n" \
    "    vec3 warmSun = vec3(1.0+0.16*warmth, 1.0+0.02*warmth, 1.0-0.18*warmth);\n" \
    "    vec3 solarColor = uSunColor*mix(warmSun,vec3(0.24,0.36,0.57),era)*liveSkySun*liveSunTint*1.08;\n" \
    "    color += sunlight*solarColor*mix(0.05, 1.0, shadow);\n" \
    "    vec3 point = uPointLightPos-vWorld; float range2 = dot(point,point);\n" \
    "    color += directLight(m,n,t,v,point*inversesqrt(max(range2,1e-4)),f0)*uPointLightColor/(1.0+0.045*range2);\n" \
    "    color += windows*mix(vec3(0.05,0.55,0.87),vec3(0.88,0.36,0.075),hash(floor(vWorld.xz*0.08)));\n" \
    "    if ((uMatClass == TERRAIN || uMatClass == STONE) && dot(uHeroPos,uHeroPos) > 1e-4) {\n" \
    "        float alt = uHeroPos.y - vWorld.y;\n" \
    "        if (alt > -2.0 && alt < 35.0) {\n" \
    "            float hFade = (1.0 - smoothstep(1.0, 35.0, max(alt, 0.0))) * smoothstep(-2.0, 0.5, alt);\n" \
    "            float rad = mix(3.6, 10.5, clamp(alt/35.0, 0.0, 1.0));\n" \
    "            vec2 oval = (vWorld.xz - uHeroPos.xz) / vec2(rad*1.25, rad*0.90);\n" \
    "            float r2 = dot(oval, oval);\n" \
    "            color *= 1.0 - 0.60*hFade*exp(-r2*1.45)*(1.0 - smoothstep(1.2, 2.5, r2));\n" \
    "        }\n" \
    "    }\n" \
    "    vec3 air; float fog;\n" \
    "    sceneHaze(distanceToCamera,era,liveHorizon,air,fog);\n" \
    "    float sunDot = max(dot(-v,l),0.0);\n" \
    "    vec3 inScatter = mix(vec3(0.32,0.22,0.10), vec3(0.76,0.30,0.08), clamp(0.42+0.55*warmth,0.0,1.0))*liveSkySun;\n" \
    "    air += inScatter*(0.14*pow(sunDot,3.0) + 0.44*pow(sunDot,9.0))*(1.0-era);\n" \
    "    if (uMatClass == RING_GATE) fog *= 0.48;\n" \
    "    if (base.a < 0.24) discard;\n" \
    "    fragColor = vec4(mix(color,air,fog),base.a);\n" \
    "}\n"

static const char *const k_rs_pbr_fs_head[] = { RS_PBR_FS_HEAD_0 };
static const char *const k_rs_pbr_fs_default_hook[] = { RS_LIVE_LOOK_DEFAULT_HOOK };
static const char *const k_rs_pbr_fs_body[] = {
    RS_PBR_FS_BODY_0, RS_PBR_FS_BODY_1, RS_PBR_FS_BODY_2, RS_PBR_FS_BODY_3,
    RS_PBR_FS_BODY_4, RS_PBR_FS_BODY_5, RS_PBR_FS_BODY_6, RS_PBR_FS_BODY_7,
    RS_PBR_FS_BODY_8, RS_PBR_FS_BODY_9, RS_PBR_FS_BODY_10
};
static const char *const k_rs_pbr_fs[] = {
    RS_PBR_FS_HEAD_0, RS_LIVE_LOOK_DEFAULT_HOOK,
    RS_PBR_FS_BODY_0, RS_PBR_FS_BODY_1, RS_PBR_FS_BODY_2, RS_PBR_FS_BODY_3,
    RS_PBR_FS_BODY_4, RS_PBR_FS_BODY_5, RS_PBR_FS_BODY_6, RS_PBR_FS_BODY_7,
    RS_PBR_FS_BODY_8, RS_PBR_FS_BODY_9, RS_PBR_FS_BODY_10
};

static const char *const k_rs_sky_vs[] = {
    "#version 330 core\n"
    "out vec2 vUV;\n"
    "void main() { vUV = vec2((gl_VertexID << 1) & 2, gl_VertexID & 2); gl_Position = vec4(vUV*2.0-1.0,1.0,1.0); }\n"
};

#define RS_SKY_FS_HEAD_0 \
    "#version 330 core\n" \
    "in vec2 vUV; layout(location=0) out vec4 fragColor;\n" \
    "uniform mat4 uInvViewProj; uniform vec3 uCameraPos, uSunDir; uniform float uTime, uFutureEra, uSunWarmth;\n" \
    "const float PI = 3.14159265, CLOUD_BASE = 150.0, CLOUD_TOP = 445.0;\n"

#define RS_SKY_FS_BODY_0 \
    "vec4 hash24(vec4 x, vec4 y) {\n" \
    "    vec4 px = fract(x*0.1031), py = fract(y*0.1031), pz = px;\n" \
    "    vec4 d = px*(py+33.33) + py*(pz+33.33) + pz*(px+33.33);\n" \
    "    px += d; py += d; pz += d; return fract((px+py)*pz);\n" \
    "}\n" \
    "float vnoise2(vec2 p) {\n" \
    "    vec2 i = floor(p), f = fract(p); f = f*f*(3.0-2.0*f);\n" \
    "    vec4 h = hash24(i.x + vec4(0.0,1.0,0.0,1.0), i.y + vec4(0.0,0.0,1.0,1.0));\n" \
    "    return mix(mix(h.x, h.y, f.x), mix(h.z, h.w, f.x), f.y);\n" \
    "}\n" \
    "float vnoise3(vec3 p) {\n" \
    "    vec3 i = floor(p), f = fract(p); f = f*f*(3.0-2.0*f);\n" \
    "    vec2 a = i.xy + i.z*vec2(37.0, 19.0), b = a + vec2(37.0, 19.0);\n" \
    "    vec4 lo = hash24(a.x + vec4(0.0,1.0,0.0,1.0), a.y + vec4(0.0,0.0,1.0,1.0));\n" \
    "    vec4 hi = hash24(b.x + vec4(0.0,1.0,0.0,1.0), b.y + vec4(0.0,0.0,1.0,1.0));\n" \
    "    vec4 m = mix(lo, hi, f.z);\n" \
    "    return mix(mix(m.x,m.y,f.x),mix(m.z,m.w,f.x),f.y);\n" \
    "}\n" \
    "float cloudDensityFast(vec3 p, float densityMul) {\n" \
    "    float height = (p.y-CLOUD_BASE)/(CLOUD_TOP-CLOUD_BASE);\n" \
    "    if (height <= 0.0 || height >= 1.0) return 0.0;\n" \
    "    float envelope = smoothstep(0.0,0.16,height)*(1.0-smoothstep(0.58,1.0,height));\n" \
    "    vec3 q = (p-vec3(uTime*6.0,0.0,uTime*2.0))*vec3(0.0028,0.0046,0.0028);\n" \
    "    float shape = 0.88*vnoise3(q) + 0.10;\n" \
    "    float cutoff = 0.48 + 0.16*height*height + 0.06*(1.0-envelope);\n" \
    "    return smoothstep(cutoff-0.05, cutoff+0.18, shape*densityMul)*envelope;\n" \
    "}\n" \
    "float cloudDensity(vec3 p, float densityMul) {\n" \
    "    float height = (p.y-CLOUD_BASE)/(CLOUD_TOP-CLOUD_BASE);\n" \
    "    if (height <= 0.0 || height >= 1.0) return 0.0;\n" \
    "    float envelope = smoothstep(0.0,0.14,height)*(1.0-smoothstep(0.56,1.0,height));\n" \
    "    vec3 q = (p-vec3(uTime*6.0,0.0,uTime*2.0))*vec3(0.0028,0.0046,0.0028);\n" \
    "    float body = vnoise3(q), folds = vnoise3(q*2.25+vec3(13.0,2.0,7.0));\n" \
    "    float shape = 0.68*body + 0.29*folds + 0.03;\n" \
    "    float cutoff = 0.46 + 0.18*height*height + 0.07*(1.0-envelope);\n" \
    "    return smoothstep(cutoff-0.045, cutoff+0.16, shape*densityMul)*envelope;\n" \
    "}\n" \
    "float phaseHG(float mu, float g) {\n" \
    "    return (1.0-g*g)/(4.0*PI*pow(max(1.0+g*g-2.0*g*mu,0.002),1.5));\n" \
    "}\n" \
    "float opticalPath(float elevation, float scaleHeight) {\n" \
    "    float h = max(elevation,0.0);\n" \
    "    return 2.0*scaleHeight/(h+sqrt(h*h+2.0*scaleHeight/6371000.0));\n" \
    "}\n"

#define RS_SKY_FS_BODY_0B \
    "vec3 atmosphere(vec3 r, vec3 sun, vec3 liveSun, vec3 liveZenith, vec3 liveHorizon) {\n" \
    "    const vec3 betaR = vec3(5.8e-6,13.5e-6,33.1e-6);\n" \
    "    float w = clamp(uSunWarmth, -0.6, 1.2);\n" \
    "    float mieScale = 0.82 + 0.36*max(w, 0.0) - 0.18*max(-w, 0.0);\n" \
    "    vec3 betaM = vec3(15e-6)*mieScale;\n" \
    "    float mu = dot(r,sun), sunPos = max(mu,0.0), h = max(0.012,r.y);\n" \
    "    vec3 rayleighDepth = betaR*opticalPath(r.y,8100.0);\n" \
    "    vec3 mieDepth = betaM*opticalPath(r.y,1250.0);\n" \
    "    vec3 tau = rayleighDepth+mieDepth, extinction = exp(-tau);\n" \
    "    vec3 solar = exp(-(betaR*opticalPath(sun.y,8100.0)+betaM*opticalPath(sun.y,1250.0)))*liveSun;\n" \
    "    float rayleigh = 3.0*(1.0+mu*mu)/(16.0*PI);\n" \
    "    float mie = 0.70*phaseHG(mu,0.76) + 0.30*phaseHG(mu,0.92);\n" \
    "    vec3 scatter = (rayleighDepth*rayleigh+mieDepth*mie)/tau;\n" \
    "    vec3 c = solar*scatter*(1.0-extinction)*6.4;\n" \
    "    vec3 midSky = mix(liveHorizon*vec3(0.42,0.58,0.88), liveZenith*2.25, 0.56);\n" \
    "    vec3 upper = mix(midSky, liveZenith, smoothstep(0.15, 0.80, h));\n" \
    "    c = mix(c, upper, 0.90*pow(h, 0.38));\n" \
    "    vec3 warmBand = mix(vec3(0.34,0.22,0.10), vec3(0.88,0.34,0.09), clamp(0.40+0.55*w,0.0,1.0))*liveSun;\n" \
    "    c += warmBand*exp(-7.4*h)*(0.24+0.76*pow(sunPos,4.2));\n" \
    "    float haze = exp(-10.5*h);\n" \
    "    c = mix(c, liveHorizon, 0.46*haze);\n" \
    "    vec3 hGlow = mix(vec3(0.46,0.30,0.14), vec3(1.04,0.44,0.12), clamp(0.38+0.55*w,0.0,1.0))*liveSun;\n" \
    "    c += hGlow*haze*pow(sunPos,3.4);\n" \
    "    c += vec3(0.20,0.06,0.12)*max(w,0.0)*haze*smoothstep(0.0,0.8,-mu)*0.50;\n" \
    "    float disk = smoothstep(0.99976,0.99989,mu);\n" \
    "    vec3 coronaTint = mix(vec3(0.88,0.66,0.34), vec3(1.32,0.58,0.18), clamp(0.38+0.55*w,0.0,1.0));\n" \
    "    vec3 discTint = mix(vec3(14.5,11.8,7.8), vec3(16.5,9.4,4.2), clamp(0.42+0.50*w,0.0,1.0));\n" \
    "    c += solar*(discTint*disk + coronaTint*(0.92*pow(sunPos,96.0) + 0.14*pow(sunPos,16.0)));\n" \
    "    return c;\n" \
    "}\n"

#define RS_SKY_FS_BODY_1 \
    "vec4 marchClouds(vec3 eye, vec3 r, vec3 sun, vec3 liveSun, vec3 liveZenith, vec3 liveHorizon, float densityMul) {\n" \
    "    if (densityMul <= 0.01) return vec4(0.0,0.0,0.0,1.0);\n" \
    "    float vy = r.y < 0.0 ? min(r.y,-1e-4) : max(r.y,1e-4);\n" \
    "    vec2 crossing = (vec2(CLOUD_BASE,CLOUD_TOP)-eye.y)/vy;\n" \
    "    float t0 = max(0.0,min(crossing.x,crossing.y)), t1 = min(max(crossing.x,crossing.y),5200.0);\n" \
    "    float span = min(t1-t0,1500.0);\n" \
    "    if (span <= 0.0) return vec4(0.0,0.0,0.0,1.0);\n" \
    "    float w = clamp(uSunWarmth, -0.6, 1.2);\n" \
    "    float mu = dot(r, sun), forward = phaseHG(mu, 0.78);\n" \
    "    float jitter = fract(52.9829189*fract(dot(gl_FragCoord.xy, vec2(0.06711056,0.00583715)))) - 0.5;\n" \
    "    float bend = 0.62*smoothstep(280.0,1350.0,span);\n" \
    "    float start = t0, transmittance = 1.0;\n" \
    "    vec3 accumulated = vec3(0.0);\n" \
    "    vec3 sunLit = mix(vec3(1.40,1.36,1.24), vec3(1.76,1.12,0.58), clamp(0.34+0.56*w,0.0,1.0))*liveSun;\n" \
    "    vec3 rimLit = mix(vec3(1.46,1.28,0.96), vec3(1.84,1.00,0.46), clamp(0.38+0.55*w,0.0,1.0))*liveSun;\n" \
    "    vec3 ambLow = mix(vec3(0.17,0.27,0.46), liveZenith*2.4 + liveHorizon*0.20, 0.45);\n" \
    "    vec3 ambHigh = mix(vec3(0.76,0.82,0.92), liveHorizon*0.85 + vec3(0.28), 0.42);\n" \
    "    for (int stepIndex = 0; stepIndex < 6; ++stepIndex) {\n" \
    "        float u = float(stepIndex+1)/6.0, end = t0+span*mix(u,u*u,bend), dt = end-start;\n" \
    "        vec3 p = eye+r*(start+dt*(0.5+0.44*jitter)); start = end;\n" \
    "        float dens = cloudDensity(p, densityMul);\n" \
    "        if (dens >= 0.01) {\n" \
    "            float sunTau = cloudDensityFast(p+sun*38.0, densityMul)*0.65 + cloudDensityFast(p+sun*105.0, densityMul)*0.35;\n" \
    "            float lit = exp(-4.2*sunTau) + 0.16*exp(-1.1*sunTau);\n" \
    "            float height = smoothstep(CLOUD_BASE,CLOUD_TOP,p.y);\n" \
    "            float edge = (1.0-smoothstep(0.04,0.62,dens))*sqrt(clamp(lit,0.0,1.4));\n" \
    "            vec3 ambient = mix(ambLow, ambHigh, height);\n" \
    "            vec3 illum = ambient + sunLit*lit*(0.58+0.46*height) + rimLit*edge*(0.24+min(forward,2.4));\n" \
    "            float opacity = 1.0 - exp(-dens*dt*0.028);\n" \
    "            accumulated += transmittance*opacity*illum;\n" \
    "            transmittance *= 1.0 - opacity;\n" \
    "            if ((1.0 - transmittance) > 0.96) break;\n" \
    "        }\n" \
    "    }\n" \
    "    vec3 dHaze = mix(vec3(0.28,0.44,0.66), liveHorizon*0.85, 0.55)*(1.0-transmittance);\n" \
    "    return vec4(mix(dHaze, accumulated, exp(-t0*0.00024)), transmittance);\n" \
    "}\n"

#define RS_SKY_FS_BODY_2 \
    "vec3 countryside(vec3 ray, vec3 sun) {\n" \
    "    float w = clamp(uSunWarmth, -0.6, 1.2), wt = clamp(0.30+0.48*w, 0.0, 1.0);\n" \
    "    vec3 liveSun = vec3(1.0);\n" \
    "    vec3 liveZenith = mix(vec3(0.025,0.115,0.42), vec3(0.022,0.068,0.32), wt);\n" \
    "    vec3 liveHorizon = mix(vec3(0.46,0.66,0.86), vec3(0.92,0.56,0.34), clamp(0.28+0.56*w,0.0,1.0));\n" \
    "    float liveCloudDens = 1.0, liveCloudShadow = 0.38;\n" \
    "    rs_live_look_sky(liveSun, liveZenith, liveHorizon, liveCloudDens, liveCloudShadow, uTime);\n" \
    "    vec3 c = atmosphere(ray, sun, liveSun, liveZenith, liveHorizon);\n" \
    "    vec4 cloud = marchClouds(uCameraPos, ray, sun, liveSun, liveZenith, liveHorizon, liveCloudDens);\n" \
    "    c = c*cloud.a+cloud.rgb;\n" \
    "    float shaft = 0.0, rsDot = dot(ray, sun);\n" \
    "    if (ray.y > -0.05 && ray.y < 0.30 && rsDot > 0.55) {\n" \
    "        for (int i = 0; i < 2; ++i) {\n" \
    "            vec3 p = uCameraPos+ray*(185.0+float(i)*260.0);\n" \
    "            float travel = max(0.0,245.0-p.y)/max(sun.y,0.08);\n" \
    "            shaft += 1.0-smoothstep(0.045,0.31,cloudDensityFast(p+sun*travel, liveCloudDens));\n" \
    "        }\n" \
    "    }\n" \
    "    vec3 shaftTint = mix(vec3(0.32,0.24,0.12), vec3(0.60,0.25,0.07), clamp(0.38+0.55*w,0.0,1.0))*liveSun;\n" \
    "    c += shaftTint*shaft*0.48*pow(max(rsDot,0.0),6.0)*cloud.a;\n" \
    "    float a = atan(ray.x,ray.z);\n" \
    "    float distant = 0.018+0.036*vnoise2(vec2(cos(a)*12.0+11.0,sin(a)*12.0));\n" \
    "    float close = 0.004+0.026*vnoise2(vec2(cos(a)*22.0+21.0,sin(a)*22.0));\n" \
    "    float elevation = ray.y+max(uCameraPos.y-24.0,0.0)*0.00016;\n" \
    "    vec3 farRidge = mix(vec3(0.18,0.32,0.48), liveHorizon*0.52, 0.50);\n" \
    "    vec3 nearRidge = mix(vec3(0.11,0.22,0.28), liveHorizon*0.32, 0.42);\n" \
    "    c = mix(c,farRidge,0.74*(1.0-smoothstep(distant-0.004,distant+0.003,elevation)));\n" \
    "    return mix(c,nearRidge,0.76*(1.0-smoothstep(close-0.005,close+0.003,elevation)));\n" \
    "}\n"

#define RS_SKY_FS_BODY_3 \
    "vec3 cityTwilight(vec3 r) {\n" \
    "    float h = r.y, heading = atan(r.x,r.z);\n" \
    "    vec3 color = mix(vec3(0.044,0.104,0.29),vec3(0.013,0.021,0.083),smoothstep(-0.07,0.82,h));\n" \
    "    float horizon = exp(-7.0*abs(h+0.06)), amber = pow(0.5+0.5*sin(heading*2.0+0.9),4.0);\n" \
    "    color += mix(vec3(0.038,0.094,0.24),vec3(0.18,0.073,0.062),amber)*horizon;\n" \
    "    float wisps = vnoise3(r*vec3(8,24,8)+vec3(uTime*0.019,0,14));\n" \
    "    color += vec3(0.10,0.14,0.27)*smoothstep(0.36,0.79,wisps)*exp(-5.0*abs(h-0.15));\n" \
    "    for (int i=0; i<3; ++i) {\n" \
    "        vec3 p = (uCameraPos+r*(160.0+float(i)*295.0))*vec3(0.0022,0.008,0.0022);\n" \
    "        float mist = vnoise3(p+vec3(uTime*0.024,0,float(i)*5.0));\n" \
    "        float density = 0.22*smoothstep(0.28,0.8,mist)*exp(-max(p.y,0.0)*0.64);\n" \
    "        color = mix(color,mix(vec3(0.052,0.15,0.41),vec3(0.14,0.076,0.21),amber),density);\n" \
    "    }\n" \
    "    return color*mix(0.23,1.0,smoothstep(-0.45,-0.035,h));\n" \
    "}\n" \
    "void main() {\n" \
    "    vec4 p = uInvViewProj*vec4(vUV*2.0-1.0,1.0,1.0);\n" \
    "    vec3 ray = normalize(p.xyz-uCameraPos*p.w);\n" \
    "    vec3 color = uFutureEra > 0.5 ? cityTwilight(ray) : countryside(ray,normalize(uSunDir));\n" \
    "    fragColor = vec4(color,1.0);\n" \
    "}\n"

static const char *const k_rs_sky_fs_head[] = { RS_SKY_FS_HEAD_0 };
static const char *const k_rs_sky_fs_default_hook[] = { RS_LIVE_LOOK_DEFAULT_HOOK };
static const char *const k_rs_sky_fs_body[] = {
    RS_SKY_FS_BODY_0, RS_SKY_FS_BODY_0B, RS_SKY_FS_BODY_1, RS_SKY_FS_BODY_2, RS_SKY_FS_BODY_3
};
static const char *const k_rs_sky_fs[] = {
    RS_SKY_FS_HEAD_0, RS_LIVE_LOOK_DEFAULT_HOOK,
    RS_SKY_FS_BODY_0, RS_SKY_FS_BODY_0B, RS_SKY_FS_BODY_1, RS_SKY_FS_BODY_2, RS_SKY_FS_BODY_3
};

static const char *const k_rs_water_vs[] = {
    "#version 330 core\n"
    "layout(location=0) in vec3 aPos; layout(location=2) in vec2 aUV;\n"
    "uniform mat4 uModel, uViewProj; uniform float uTime; out vec3 vWorld; out vec2 vUV;\n"
    "void main() {\n"
    "    vec4 p = uModel*vec4(aPos,1.0);\n"
    "    p.y += 0.020*sin(dot(p.xz,vec2(0.24,0.41))-uTime*1.9) + 0.011*sin(dot(p.xz,vec2(-0.57,0.33))+uTime*2.6);\n"
    "    vWorld = p.xyz; vUV = aUV; gl_Position = uViewProj*p;\n"
    "}\n"
};
static const char *const k_rs_water_fs[] = {
    "#version 330 core\n"
    "in vec3 vWorld; in vec2 vUV; layout(location=0) out vec4 fragColor;\n"
    "uniform vec3 uCameraPos, uSunDir, uSunColor, uViaductOrigin, uViaductForward; uniform float uTime, uSunWarmth;\n"
    "vec4 hash24(vec4 x, vec4 y) {\n"
    "    vec4 px = fract(x*0.1031), py = fract(y*0.1031), pz = px;\n"
    "    vec4 d = px*(py+33.33) + py*(pz+33.33) + pz*(px+33.33);\n"
    "    px += d; py += d; pz += d; return fract((px+py)*pz);\n"
    "}\n"
    "float vnoise2(vec2 p) {\n"
    "    vec2 i = floor(p), f = fract(p); f = f*f*(3.0-2.0*f);\n"
    "    vec4 h = hash24(i.x + vec4(0.0,1.0,0.0,1.0), i.y + vec4(0.0,0.0,1.0,1.0));\n"
    "    return mix(mix(h.x, h.y, f.x), mix(h.z, h.w, f.x), f.y);\n"
    "}\n"
    "float cloudShadowFactor(vec2 xz, float time, vec3 sunDir) {\n"
    "    vec2 proj = xz + sunDir.xz*(210.0/max(sunDir.y, 0.14));\n"
    "    vec2 p = (proj - time*vec2(6.0, 2.0))*0.0022;\n"
    "    float n = vnoise2(p)*0.68 + vnoise2(p*2.17 + vec2(11.3, 5.7))*0.32;\n"
    "    return mix(1.0, 0.62, smoothstep(0.40, 0.72, n));\n"
    "}\n"
    "vec2 rippleSlope(vec2 p, float frequency, vec2 flow, float strength, float footprint) {\n"
    "    vec2 q = p*frequency + flow*uTime, i = floor(q), f = fract(q);\n"
    "    vec2 u = f*f*f*(f*(f*6.0-15.0)+10.0), du = 30.0*f*f*(f-1.0)*(f-1.0);\n"
    "    vec4 h = hash24(i.x + vec4(0.0,1.0,0.0,1.0), i.y + vec4(0.0,0.0,1.0,1.0));\n"
    "    vec2 slope = vec2(mix(h.y-h.x,h.w-h.z,u.y),mix(h.z-h.x,h.w-h.y,u.x))*du;\n"
    "    return slope*strength*(1.0-smoothstep(0.18,0.80,footprint*frequency));\n"
    "}\n"
    "vec3 riverNormal(vec2 p, float dist) {\n"
    "    float distFade = 1.0 / (1.0 + dist * 0.011);\n"
    "    float fp = max(length(dFdx(p)),length(dFdy(p)));\n"
    "    vec2 s = rippleSlope(p,0.22,vec2(-0.18,0.12),0.044,fp)\n"
    "           + rippleSlope(p,0.58,vec2(-0.36,-0.22),0.036,fp)\n"
    "           + rippleSlope(p,1.34,vec2(-0.60,0.34),0.028,fp);\n"
    "    if (dist < 220.0) {\n"
    "        float fineFade = 1.0 - smoothstep(130.0, 220.0, dist);\n"
    "        s += (rippleSlope(p,2.88,vec2(-0.92,-0.54),0.018,fp)\n"
    "            + rippleSlope(p,5.60,vec2(-1.38,0.76),0.012,fp))*fineFade;\n"
    "    }\n"
    "    return normalize(vec3(-s.x*distFade,1.0,-s.y*distFade));\n"
    "}\n"
    "vec3 reflectedSky(vec3 r, vec3 sun) {\n"
    "    float w = clamp(uSunWarmth, -0.6, 1.2), h = max(r.y,0.0), sd = max(dot(r,sun),0.0);\n"
    "    float wt = clamp(0.28+0.56*w, 0.0, 1.0);\n"
    "    vec3 hor = mix(vec3(0.46,0.66,0.86), vec3(0.90,0.55,0.34), wt);\n"
    "    vec3 mid = mix(vec3(0.08,0.28,0.66), vec3(0.13,0.21,0.50), wt);\n"
    "    vec3 zen = mix(vec3(0.024,0.115,0.42), vec3(0.022,0.070,0.32), clamp(0.32+0.48*w,0.0,1.0));\n"
    "    vec3 sky = mix(hor, mid, smoothstep(0.0,0.26,pow(h,0.52)));\n"
    "    sky = mix(sky, zen, smoothstep(0.18,0.82,h));\n"
    "    vec3 hGlow = mix(vec3(0.36,0.22,0.10), vec3(0.88,0.34,0.09), clamp(0.38+0.55*w,0.0,1.0));\n"
    "    sky += hGlow*exp(-6.8*h)*(0.20+0.80*pow(sd,4.2));\n"
    "    vec2 projected = vWorld.xz+r.xz*(210.0/max(r.y,0.07));\n"
    "    vec2 p = (projected-uTime*vec2(6.0,2.0))*0.0029;\n"
    "    float clouds = 0.72*vnoise2(p)+0.28*vnoise2(p*2.13+14.0);\n"
    "    float shadow = smoothstep(0.36,0.73,vnoise2(p+sun.xz*0.21));\n"
    "    vec3 cTop = mix(vec3(1.44,1.42,1.34), vec3(1.70,1.12,0.64), clamp(0.36+0.55*w,0.0,1.0));\n"
    "    vec3 cumulus = mix(vec3(0.18,0.29,0.48), cTop, 1.0-shadow*0.76);\n"
    "    sky = mix(sky,cumulus,smoothstep(0.45,0.68,clouds)*smoothstep(0.022,0.16,h));\n"
    "    vec3 sunTint = mix(vec3(1.04,0.80,0.46), vec3(1.24,0.58,0.18), clamp(0.40+0.55*w,0.0,1.0));\n"
    "    return sky + sunTint*0.78*pow(sd,24.0);\n"
    "}\n"
    ,
    "void bridgeEffects(vec3 l, vec3 r, vec3 n, out float shade, out float reflMask, out vec3 reflCol) {\n"
    "    vec2 forward = uViaductForward.xz, origin = uViaductOrigin.xz;\n"
    "    if (dot(forward,forward)<0.1) { forward = vec2(0,1); origin = vec2(110,798); }\n"
    "    forward = normalize(forward);\n"
    "    vec2 right = vec2(forward.y, -forward.x);\n"
    "    vec2 delta = vWorld.xz - origin;\n"
    "    float along = dot(delta, forward), lateral = dot(delta, right);\n"
    "    float inSpan = 1.0 - smoothstep(302.0, 319.0, abs(lateral));\n"
    "    float castOffset = 20.0*dot(l.xz, forward)/max(l.y, 0.14);\n"
    "    float vault = 1.0 - smoothstep(3.5, 11.0, abs(along));\n"
    "    float deck = 1.0 - smoothstep(2.5, 8.5, abs(along + castOffset));\n"
    "    float arch = abs(mod(lateral + 24.0, 48.0) - 24.0);\n"
    "    float pier = smoothstep(16.5, 21.8, arch)*(1.0 - smoothstep(6.5, 18.0, abs(along)));\n"
    "    shade = 1.0 - (0.44*vault + 0.26*deck + 0.24*pier)*inSpan;\n"
    "    float rAlong = dot(r.xz, forward), rLat = dot(r.xz, right);\n"
    "    float tHit = (abs(rAlong) > 0.04) ? (-along / rAlong) : -1.0;\n"
    "    reflMask = 0.0; reflCol = vec3(0.08, 0.068, 0.052);\n"
    "    if (tHit > 0.0 && tHit < 150.0) {\n"
    "        float hitY = max(r.y, 0.02)*tHit + n.x*6.0;\n"
    "        float hitLat = lateral + rLat*tHit + n.z*4.0;\n"
    "        float hitSpan = 1.0 - smoothstep(300.0, 318.0, abs(hitLat));\n"
    "        float hitArch = abs(mod(hitLat + 24.0, 48.0) - 24.0);\n"
    "        float archTop = 14.0 + sqrt(max(0.0, 17.0*17.0 - min(hitArch, 17.0)*min(hitArch, 17.0)))*0.95;\n"
    "        float isPier = smoothstep(15.5, 18.5, hitArch);\n"
    "        float isDeck = smoothstep(archTop - 1.5, archTop + 2.5, hitY);\n"
    "        float belowTop = 1.0 - smoothstep(32.5, 36.0, hitY);\n"
    "        float body = max(isPier, isDeck) * belowTop * hitSpan;\n"
    "        float distFade = 1.0 - smoothstep(18.0, 135.0, tHit);\n"
    "        reflMask = clamp(body * distFade * 0.78, 0.0, 0.78);\n"
    "        float stoneTex = 0.78 + 0.34*vnoise2(vec2(hitLat*0.45, hitY*0.65));\n"
    "        reflCol = mix(vec3(0.09,0.074,0.052), vec3(0.20,0.155,0.105), smoothstep(6.0,28.0,hitY))*stoneTex;\n"
    "    }\n"
    "}\n"
    ,
    "void main() {\n"
    "    vec3 delta = uCameraPos-vWorld; float dist = length(delta);\n"
    "    vec3 v = delta/max(dist,1e-4), l = normalize(uSunDir);\n"
    "    vec3 n = riverNormal(vWorld.xz,dist), r = reflect(-v,n);\n"
    "    float w = clamp(uSunWarmth, -0.6, 1.2), nv = max(dot(n,v),0.0);\n"
    "    float bedVar = vnoise2(vWorld.xz*0.24);\n"
    "    float edgeNoise = (vnoise2(vWorld.xz*0.068)-0.5)*0.16 + (bedVar-0.5)*0.05;\n"
    "    float bank = smoothstep(0.54, 0.99, abs(vUV.x*2.0-1.0) + edgeNoise);\n"
    "    float depth = mix(3.10, 0.22, bank);\n"
    "    vec3 absorption = exp(-depth*vec3(1.78, 0.92, 0.68)/max(nv,0.32));\n"
    "    vec3 deep = vec3(0.011, 0.056, 0.088);\n"
    "    vec3 shallows = mix(vec3(0.09,0.125,0.062), vec3(0.18,0.16,0.082), bedVar)*(0.82+0.26*bedVar);\n"
    "    vec3 water = deep*(1.0-absorption) + shallows*absorption;\n"
    "    float f = mix(0.035, 0.98, pow(clamp(1.0-nv,0.0,1.0), 4.4))*mix(1.0, 0.62, bank);\n"
    "    float shade, brMask; vec3 brCol;\n"
    "    bridgeEffects(l, r, n, shade, brMask, brCol);\n"
    "    float cShade = cloudShadowFactor(vWorld.xz, uTime, l);\n"
    "    float totalShade = shade * mix(0.76, 1.0, cShade);\n"
    "    vec3 refl = mix(reflectedSky(r,l), brCol, brMask);\n"
    "    vec3 color = mix(water, refl, f)*totalShade;\n"
    "    if (bank > 0.78) {\n"
    "        float bankFoam = smoothstep(0.80,0.97,bank)*smoothstep(0.48,0.82,vnoise2(vWorld.xz*1.4 + uTime*vec2(-0.3,0.1)));\n"
    "        color = mix(color, vec3(0.38,0.44,0.40)*totalShade, bankFoam*0.26);\n"
    "    }\n"
    "    vec3 h = normalize(l+v+vec3(0,1e-5,0)); float nh = max(dot(n,h),0.0);\n"
    "    float sparkle = pow(nh,520.0)*1.65 + pow(nh,110.0)*0.34 + pow(nh,26.0)*0.065;\n"
    "    vec3 glintTint = mix(vec3(1.00,0.90,0.70), vec3(1.24,0.66,0.22), clamp(0.42+0.55*w,0.0,1.0));\n"
    "    color += sparkle*uSunColor*glintTint*shade*cShade*(1.0 - 0.80*brMask);\n"
    "    float effDist = max(dist - 28.0, 0.0);\n"
    "    float haze = 1.0 - exp(-effDist*0.00032);\n"
    "    vec3 air = mix(vec3(0.26,0.47,0.74), vec3(0.76,0.50,0.34), clamp(0.22+0.54*w,0.0,1.0));\n"
    "    air += mix(vec3(0.30,0.20,0.09), vec3(0.74,0.28,0.07), clamp(0.40+0.55*w,0.0,1.0))*pow(max(dot(-v,l),0.0),8.0)*0.44;\n"
    "    fragColor = vec4(mix(color,air,haze),1.0);\n"
    "}\n"
};

static const char *const k_rs_vfx_vs[] = {
    "#version 330 core\n"
    "layout(location=0) in vec3 aPos; layout(location=2) in vec2 aUV;\n"
    "layout(location=3) in vec4 aTintAlpha; layout(location=4) in vec2 aKindSeed;\n"
    "uniform mat4 uViewProj; out vec2 vUV; flat out vec4 vTintAlpha; flat out float vSeed; flat out int vKind;\n"
    "void main() { vUV = aUV; vTintAlpha = aTintAlpha; vSeed = aKindSeed.y; vKind = int(aKindSeed.x); gl_Position = uViewProj*vec4(aPos,1.0); }\n"
};
static const char *const k_rs_vfx_fs[] = {
    "#version 330 core\n"
    "in vec2 vUV; layout(location=0) out vec4 fragColor;\n"
    "flat in vec4 vTintAlpha; flat in float vSeed; flat in int vKind;\n"
    "uniform vec3 uSunColor; uniform vec2 uSunScreenDir; uniform float uTime;\n"
    "vec4 hash24(vec4 x, vec4 y) {\n"
    "    vec4 px = fract(x*0.1031), py = fract(y*0.1031), pz = px;\n"
    "    vec4 d = px*(py+33.33) + py*(pz+33.33) + pz*(px+33.33);\n"
    "    px += d; py += d; pz += d; return fract((px+py)*pz);\n"
    "}\n"
    "float vnoise3(vec3 p) {\n"
    "    vec3 i = floor(p), f = fract(p); f = f*f*(3.0-2.0*f);\n"
    "    vec2 a = i.xy + i.z*vec2(37.0, 19.0), b = a + vec2(37.0, 19.0);\n"
    "    vec4 lo = hash24(a.x + vec4(0.0,1.0,0.0,1.0), a.y + vec4(0.0,0.0,1.0,1.0));\n"
    "    vec4 hi = hash24(b.x + vec4(0.0,1.0,0.0,1.0), b.y + vec4(0.0,0.0,1.0,1.0));\n"
    "    vec4 m = mix(lo, hi, f.z);\n"
    "    return mix(mix(m.x,m.y,f.x),mix(m.z,m.w,f.x),f.y);\n"
    "}\n"
    "float density(vec3 p) {\n"
    "    vec3 q = p*2.6+vec3(1.0,1.83,4.06)*vSeed-uTime*vec3(0.16,0.31,0.11);\n"
    "    float turb = 0.68*vnoise3(q)+0.32*vnoise3(q*2.19);\n"
    "    float shell = 1.0-dot(p,p);\n"
    "    return smoothstep(0.0,0.29,shell)*clamp(0.42+2.2*(turb-0.5)+0.52*shell,0.0,1.0);\n"
    "}\n"
    "vec3 blackbody(float heat) {\n"
    "    vec3 ember = vec3(1.6,0.13,0.025), orange = vec3(4.4,1.16,0.14), white = vec3(6.5,5.4,3.7);\n"
    "    return mix(mix(ember,orange,smoothstep(0.08,0.55,heat)),white,smoothstep(0.47,1.0,heat));\n"
    "}\n"
    "vec4 volume(vec2 p, bool flame) {\n"
    "    float chord = sqrt(max(1.0-dot(p,p),0.0)), dt = 2.0*chord/5.0, trans = 1.0;\n"
    "    vec3 scattered = vec3(0), lightDir = normalize(vec3(uSunScreenDir,0.55));\n"
    "    for (int i=0; i<5; ++i) {\n"
    "        vec3 q = vec3(p,chord-(float(i)+0.5)*dt);\n"
    "        float rho = density(q), op = 1.0-exp(-2.6*rho*dt), lit = exp(-2.8*density(q+lightDir*0.32));\n"
    "        vec3 col = vTintAlpha.rgb*(0.21+0.54*lit) + 0.06*uSunColor*lit;\n"
    "        if (flame) {\n"
    "            float heat = clamp((1.0-dot(q,q))*rho*1.15,0.0,1.0);\n"
    "            col = mix(col,blackbody(heat)*mix(vec3(1),vTintAlpha.rgb,0.24),smoothstep(0.06,0.66,heat));\n"
    "        }\n"
    "        scattered += col*trans*op; trans *= 1.0-op;\n"
    "        if (trans < 0.03) break;\n"
    "    }\n"
    "    return vec4(scattered*vTintAlpha.a,(1.0-trans)*vTintAlpha.a);\n"
    "}\n"
    ,
    "vec4 contrail(vec2 p) {\n"
    "    float x = vUV.x;\n"
    "    float swirl = 0.065*x*sin(12.0*x + vSeed - 3.6*uTime);\n"
    "    float y = (p.y - swirl)/(0.15 + 0.50*x);\n"
    "    float core = exp(-20.0*y*y), ribbon = exp(-5.2*y*y), halo = exp(-1.8*y*y);\n"
    "    float w0 = vnoise3(vec3(x*6.5 - uTime*1.8, y*2.4, vSeed));\n"
    "    float w1 = vnoise3(vec3(x*14.0 - uTime*3.1, y*4.8, vSeed*1.7));\n"
    "    float wisp = 0.78 + 0.28*w0 + 0.14*w1;\n"
    "    float silk = (0.56*core + 0.36*ribbon + 0.18*halo)*wisp;\n"
    "    float a = clamp(vTintAlpha.a*silk*smoothstep(0.0,0.05,x)*(1.0-smoothstep(0.24,1.0,x)), 0.0, 1.0);\n"
    "    vec3 tint = max(vTintAlpha.rgb, vec3(0.04));\n"
    "    float satPeak = max(tint.r, max(tint.g, tint.b));\n"
    "    vec3 hotCore = mix(tint*1.95, tint*1.55 + vec3(0.55*satPeak), 0.55);\n"
    "    vec3 col = mix(tint*1.22, hotCore + 0.12*uSunColor, clamp(core*0.82 + ribbon*0.24, 0.0, 1.0));\n"
    "    return vec4(col*a, a);\n"
    "}\n"
    "vec2 lobe(vec2 p, float radius, vec3 sun) {\n"
    "    vec2 q = p/radius; float z = sqrt(max(0.0,1.0-dot(q,q)));\n"
    "    float light = smoothstep(-0.46,0.92,dot(vec3(q,z),sun));\n"
    "    return vec2(1.0,light)*z*z*radius;\n"
    "}\n"
    "vec4 cloudPuff(vec2 p) {\n"
    "    vec3 sun = normalize(vec3(uSunScreenDir,0.45));\n"
    "    vec2 sun2 = normalize(uSunScreenDir + vec2(1e-4, 0.0));\n"
    "    float b0 = vnoise3(vec3(p*3.8,vSeed+0.042*uTime));\n"
    "    float b1 = vnoise3(vec3(p*7.4,vSeed*1.7+0.068*uTime));\n"
    "    float billow = 0.72*b0 + 0.28*b1;\n"
    "    vec2 q = p*(0.92+0.18*billow);\n"
    "    vec2 mass = lobe(q-vec2(0.02,0.21),0.69,sun) + lobe(q+vec2(0.46,0.09),0.46,sun)\n"
    "              + lobe(q-vec2(0.39,-0.14),0.52,sun) + lobe(q+vec2(0.08,0.36),0.49,sun);\n"
    "    float lit = mass.y/max(mass.x,0.001);\n"
    "    float topShade = smoothstep(-0.62,0.62,p.y);\n"
    "    float shade = clamp(lit*0.76 + topShade*0.26, 0.0, 1.0);\n"
    "    vec3 under = vec3(0.24,0.38,0.62), top = vec3(1.54,1.42,1.18);\n"
    "    vec3 c = mix(under, top, shade) * (vTintAlpha.rgb * 1.08);\n"
    "    float rimEdge = (1.0-smoothstep(0.06,0.62,mass.x))*smoothstep(0.02,0.18,mass.x);\n"
    "    float sunSide = pow(max(dot(normalize(p+vec2(1e-4)), sun2), 0.0), 2.2);\n"
    "    c += uSunColor*vec3(1.14,0.96,0.72)*rimEdge*(0.24+0.78*sunSide)*(0.42+0.58*lit);\n"
    "    float a = vTintAlpha.a*(1.0-exp(-mass.x*(1.45+billow)))*(1.0-smoothstep(0.62,1.0,dot(p,p)));\n"
    "    return vec4(c*a,a);\n"
    "}\n"
    "vec4 beam(vec2 p) {\n"
    "    float caps = smoothstep(0.0,0.075,vUV.x)*(1.0-smoothstep(0.93,1.0,vUV.x)), y = p.y;\n"
    "    if (vKind == 5) {\n"
    "        y += sin(p.x*14.0+uTime*32.0+vSeed)*0.24 + sin(p.x*41.0-uTime*21.0+vSeed*3.0)*0.10;\n"
    "    }\n"
    "    float core = exp(-y*y*(vKind==5 ? 60.0 : 32.0)), glow = exp(-y*y*4.4);\n"
    "    vec3 tint = vKind == 5 ? mix(vec3(0.08,0.69,2.0),vTintAlpha.rgb,0.52) : vTintAlpha.rgb;\n"
    "    vec3 color = tint*(0.8+1.5*core)+vec3(1.9,2.1,2.35)*core;\n"
    "    return vec4(color,vTintAlpha.a*caps*(0.34*glow+0.66*core));\n"
    "}\n"
    "void main() {\n"
    "    vec2 p = vUV*2.0-1.0; float r2 = dot(p,p);\n"
    "    if (vKind == 6) { fragColor = contrail(p); }\n"
    "    else if (vKind == 7) { if (r2 >= 1.0) discard; fragColor = cloudPuff(p); }\n"
    "    else if (vKind == 0 || vKind == 1) { if (r2 >= 1.0) discard; fragColor = volume(p,vKind==1); }\n"
    "    else if (vKind == 3 || vKind == 5) { vec4 l = beam(p); fragColor = vec4(l.rgb*l.a,0.0); }\n"
    "    else {\n"
    "        float core = exp(-r2*18.0), skirt = exp(-r2*4.7)*(1.0-smoothstep(0.70,1.0,r2));\n"
    "        float spark = vKind==2 ? 1.0 : 0.0;\n"
    "        vec3 glow = vTintAlpha.rgb*(1.0+1.6*core)+spark*core*vec3(2.1,1.2,0.45);\n"
    "        fragColor = vec4(glow*vTintAlpha.a*mix(skirt,core,0.67*spark),0.0);\n"
    "    }\n"
    "}\n"
};

static const char *const k_rs_prop_vs[] = {
    "#version 330 core\n"
    "layout(location=0) in vec3 aPos; layout(location=2) in vec2 aUV;\n"
    "uniform mat4 uModel, uViewProj; out vec2 vDisc; out vec3 vWorld; flat out vec3 vNormal;\n"
    "void main() {\n"
    "    vDisc = aUV*2.0-1.0; vec4 p = uModel*vec4(aPos,1.0); vWorld = p.xyz;\n"
    "    vNormal = normalize(transpose(inverse(mat3(uModel)))*vec3(0,0,1)); gl_Position = uViewProj*p;\n"
    "}\n"
};
static const char *const k_rs_prop_fs[] = {
    "#version 330 core\n"
    "in vec2 vDisc; in vec3 vWorld; flat in vec3 vNormal; layout(location=0) out vec4 fragColor;\n"
    "uniform vec3 uCameraPos, uSunDir, uSunColor; uniform float uPropAngle, uShutterAngle = 2.45;\n"
    "const float PI = 3.14159265;\n"
    "float sweptArea(float x, float hw) { float a = x+hw; return floor(a/PI)*2.0*hw+min(mod(a,PI),2.0*hw); }\n"
    "void main() {\n"
    "    float r = length(vDisc);\n"
    "    if (r >= 1.0 || r <= 0.035) discard;\n"
    "    float phi = atan(vDisc.y,vDisc.x)-uPropAngle + r*0.20+r*r*0.07;\n"
    "    float width = mix(0.112,0.036,smoothstep(0.52,1.0,r)), arc = atan(width,max(r,0.08));\n"
    "    float exposure = max(abs(uShutterAngle),0.002);\n"
    "    float op = clamp((sweptArea(phi+0.5*exposure,arc)-sweptArea(phi-0.5*exposure,arc))/exposure,0.0,1.0);\n"
    "    float brass = smoothstep(0.84,0.925,r);\n"
    "    op = mix(op,0.105,brass*smoothstep(0.5,2.4,exposure)*0.68)*smoothstep(0.035,0.12,r)*(1.0-smoothstep(0.945,1.0,r));\n"
    "    if (op < 0.01) discard;\n"
    "    float grain = 0.5+0.5*sin(r*213.0+2.1*sin(r*35.0+phi*2.0));\n"
    "    vec3 wood = mix(vec3(0.095,0.033,0.013),vec3(0.32,0.13,0.044),grain), metal = vec3(0.68,0.42,0.12);\n"
    "    vec3 view = normalize(uCameraPos-vWorld), n = faceforward(vNormal,-view,vNormal), l = normalize(uSunDir);\n"
    "    vec3 h = normalize(view+l+n*1e-5);\n"
    "    float glint = pow(max(dot(n,h),0.0),mix(34.0,98.0,brass)) + 0.29*pow(abs(cos(phi+0.48)),18.0)*pow(max(dot(n,h),0.0),8.0);\n"
    "    vec3 color = mix(wood,metal,brass)*(0.48+0.52*max(dot(n,l),0.0)) + uSunColor*glint*mix(0.09,0.62,brass);\n"
    "    fragColor = vec4(color,op);\n"
    "}\n"
};

static const char *const k_rs_bright_fs[] = {
    "#version 330 core\n"
    "in vec2 vUV; layout(location=0) out vec4 fragColor;\n"
    "uniform sampler2D uSceneTex; uniform float uBloomThreshold = 1.45;\n"
    "void main() {\n"
    "    vec2 px = 0.5/vec2(textureSize(uSceneTex,0));\n"
    "    vec3 hdr = (texture(uSceneTex,vUV+px*vec2(-1,-1)).rgb + texture(uSceneTex,vUV+px*vec2( 1,-1)).rgb\n"
    "              + texture(uSceneTex,vUV+px*vec2(-1, 1)).rgb + texture(uSceneTex,vUV+px*vec2( 1, 1)).rgb)*0.25;\n"
    "    float peak = max(hdr.r,max(hdr.g,hdr.b)), knee = max(0.05,uBloomThreshold*0.42);\n"
    "    float soft = clamp(peak-uBloomThreshold+knee,0.0,2.0*knee);\n"
    "    fragColor = vec4(hdr*(max(peak-uBloomThreshold,soft*soft/(4.0*knee))/max(peak,1e-5)),1.0);\n"
    "}\n"
};
static const char *const k_rs_blur_fs[] = {
    "#version 330 core\n"
    "in vec2 vUV; layout(location=0) out vec4 fragColor;\n"
    "uniform sampler2D uSourceTex; uniform vec2 uDirection;\n"
    "void main() {\n"
    "    vec2 d = uDirection/vec2(textureSize(uSourceTex,0));\n"
    "    vec3 c = texture(uSourceTex,vUV).rgb*0.227027027\n"
    "           + (texture(uSourceTex,vUV+d*1.384615385).rgb + texture(uSourceTex,vUV-d*1.384615385).rgb)*0.316216216\n"
    "           + (texture(uSourceTex,vUV+d*3.230769231).rgb + texture(uSourceTex,vUV-d*3.230769231).rgb)*0.070270270;\n"
    "    fragColor = vec4(c,1.0);\n"
    "}\n"
};
static const char *const k_rs_composite_fs[] = {
    "#version 330 core\n"
    "in vec2 vUV; layout(location=0) out vec4 fragColor;\n"
    "uniform sampler2D uSceneTex, uBloomTex, uDepthTex;\n"
    "uniform float uDofStrength, uDofFocus, uTime, uFutureEra, uFlash;\n"
    "uniform float uNear = 0.10, uFar = 3000.0, uExposure = 1.0, uBloomStrength = 0.36;\n"
    "uniform float uCloudMist, uSpeedFactor, uBloomScale;\n"
    "vec3 aces(vec3 x) { return clamp((x*(2.51*x+0.03))/(x*(2.43*x+0.59)+0.14),0.0,1.0); }\n"
    "float luma(vec3 c) { return dot(c/(1.0+c),vec3(0.2126,0.7152,0.0722)); }\n"
    "vec3 scene(vec2 uv) { return max(texture(uSceneTex,clamp(uv,vec2(0),vec2(1))).rgb,vec3(0)); }\n"
    "vec3 fxaa(vec2 px) {\n"
    "    vec3 m = scene(vUV); float lm = luma(m);\n"
    "    float nw = luma(scene(vUV+px*vec2(-1, 1))), ne = luma(scene(vUV+px*vec2( 1, 1)));\n"
    "    float sw = luma(scene(vUV+px*vec2(-1,-1))), se = luma(scene(vUV+px*vec2( 1,-1)));\n"
    "    float lo = min(lm,min(min(nw,ne),min(sw,se))), hi = max(lm,max(max(nw,ne),max(sw,se)));\n"
    "    if (hi-lo < max(0.021,hi*0.115)) return m;\n"
    "    vec2 dir = vec2(-((nw+ne)-(sw+se)),(nw+sw)-(ne+se));\n"
    "    float reduce = max((nw+ne+sw+se)*0.03125,0.006);\n"
    "    dir = clamp(dir/(min(abs(dir.x),abs(dir.y))+reduce),vec2(-8),vec2(8))*px;\n"
    "    vec3 a = 0.5*(scene(vUV-dir/6.0)+scene(vUV+dir/6.0));\n"
    "    vec3 b = 0.5*a+0.25*(scene(vUV-dir*0.5)+scene(vUV+dir*0.5));\n"
    "    float lb = luma(b); return lb < lo || lb > hi ? a : b;\n"
    "}\n"
    "float distanceAt(vec2 uv) {\n"
    "    float z = texture(uDepthTex,clamp(uv,vec2(0),vec2(1))).r;\n"
    "    return uNear*uFar/max(uFar-z*(uFar-uNear),1e-5);\n"
    "}\n"
    "vec3 depthOfField(vec3 center, vec2 px) {\n"
    "    float depth = distanceAt(vUV), focus = max(uDofFocus,uNear);\n"
    "    float coc = clamp(abs(depth-focus)/max(depth,focus*0.62),0.0,1.0)*uDofStrength;\n"
    "    if (coc < 0.035) return center;\n"
    "    const vec2 ring[8] = vec2[8](vec2(1,0),vec2(0.707,0.707),vec2(0,1),vec2(-0.707,0.707),\n"
    "                                 vec2(-1,0),vec2(-0.707,-0.707),vec2(0,-1),vec2(0.707,-0.707));\n"
    "    vec3 sum = center*2.0; float weightSum = 2.0;\n"
    "    for (int i=0; i<8; ++i) {\n"
    "        vec2 at = vUV+ring[i]*px*(0.9+5.8*coc);\n"
    "        float w = smoothstep(depth*0.79,depth*0.99,distanceAt(at));\n"
    "        sum += scene(at)*w; weightSum += w;\n"
    "    }\n"
    "    return mix(center,sum/weightSum,smoothstep(0.035,0.68,coc));\n"
    "}\n"
    ,
    "vec3 filmGrade(vec3 c) {\n"
    "    float era = clamp(uFutureEra,0.0,1.0);\n"
    "    float y = dot(c, vec3(0.2126,0.7152,0.0722));\n"
    "    float toe = mix(0.86, 1.06, smoothstep(0.02, 0.55, y));\n"
    "    vec3 rich = max(c * toe, vec3(0.0));\n"
    "    float yr = dot(rich, vec3(0.2126,0.7152,0.0722));\n"
    "    vec3 warm = mix(vec3(yr), rich, 1.15)*vec3(1.03, 1.005, 0.985);\n"
    "    float hiRoll = smoothstep(1.2, 4.2, yr);\n"
    "    warm = mix(warm, vec3(yr)*vec3(1.02, 0.99, 0.94), 0.14*hiRoll);\n"
    "    vec3 cool = mix(vec3(yr), rich, 1.06)*vec3(0.92, 1.025, 1.10);\n"
    "    cool += vec3(0.045, 0.015, -0.022)*smoothstep(0.48, 1.0, yr);\n"
    "    return max(mix(warm, cool, era), vec3(0.0));\n"
    "}\n"
    "void main() {\n"
    "    vec2 px = 1.0/vec2(textureSize(uSceneTex,0));\n"
    "    vec3 hdr = fxaa(px);\n"
    "    if (uDofStrength > 0.0) hdr = depthOfField(hdr,px);\n"
    "    vec2 radial = vUV-0.5;\n"
    "    float speed = smoothstep(0.0,1.0,uSpeedFactor)*smoothstep(0.045,0.38,dot(radial,radial));\n"
    "    if (uSpeedFactor > 0.0) {\n"
    "        vec2 delta = radial*(0.005*speed);\n"
    "        hdr = mix(hdr,0.5*(scene(vUV-delta)+scene(vUV-2.0*delta)),0.31*speed);\n"
    "    }\n"
    "    float bloomMul = uBloomScale > 0.01 ? uBloomScale : 1.0;\n"
    "    vec3 bloom = max(texture(uBloomTex,vUV).rgb, vec3(0.0));\n"
    "    bloom = bloom/(1.0 + 0.22*bloom);\n"
    "    hdr += uBloomStrength*0.72*bloomMul*bloom;\n"
    "    float mist = smoothstep(0.0,1.0,uCloudMist);\n"
    "    hdr = mix(hdr,mix(vec3(0.84,0.98,1.15),vec3(1.78,1.52,1.16),vUV.y),0.90*mist);\n"
    "    hdr += vec3(0.78,0.93,1.15)*max(uFlash,0.0)*3.5;\n"
    "    vec3 c = aces(filmGrade(hdr*uExposure));\n"
    "    c = mix(c, c*c*(3.0 - 2.0*c), 0.16);\n"
    "    vec2 p = vUV*2.0-1.0;\n"
    "    c *= 1.0 - 0.155*smoothstep(0.28,1.85,dot(p,p)) - 0.065*speed;\n"
    "    c = pow(max(c,0.0),vec3(1.0/2.2));\n"
    "    vec3 g = fract(vec3(gl_FragCoord.xy,floor(uTime*60.0))*vec3(0.1031,0.11369,0.13787));\n"
    "    g += dot(g,g.yxz+19.19);\n"
    "    float grain = (fract((g.x+g.y)*g.z)-0.5)*0.014;\n"
    "    fragColor = vec4(clamp(c+grain,0.0,1.0),1.0);\n"
    "}\n"
};

/* Every fullscreen pass uses the same vertex stage. */
#define k_rs_bright_vs k_rs_sky_vs
#define k_rs_blur_vs k_rs_sky_vs
#define k_rs_composite_vs k_rs_sky_vs

#endif /* SKY_COMBAT_OPENWORLD_REDSHIFT_SHADERS_H */
