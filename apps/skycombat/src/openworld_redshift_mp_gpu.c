/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
/* Purpose: OpenGL 3.3 Core instanced 256-aircraft, 1024-drone, and 512-tracer renderer for Sky War 256. */

#include "sky_combat/openworld_redshift_mp.h"

#include <external/glad.h>
#include <math.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

enum {
    MP_INST_LOC_BASE = 8,
    MP_INST_LOC_COUNT = 5,
    MP_MID_PRIM_MIN_VERTS = 120,
    MP_FAR_MAX_VERTS = 128,
    MP_DRONE_MAX_VERTS = 160,
    MP_TRACER_VERTS_PER_ITEM = 6,
    MP_TRACER_MAX_VERTS = RS_MP_MAX_TRACERS * MP_TRACER_VERTS_PER_ITEM,
};

static const float k_lod_near_m = 320.0f;
static const float k_lod_mid_m = 1050.0f;
static const float k_lod_far_m = 2900.0f;
static const float k_drone_max_m = 1600.0f;
static const float k_aircraft_radius_m = 12.0f;
static const float k_drone_radius_m = 4.0f;

/* 80-byte per-instance GPU payload: 4x4 column-major model matrix + RGBA team/emissive tint. */
struct mp_inst_data {
    float col0[4];
    float col1[4];
    float col2[4];
    float col3[4];
    float tint[4];
};
static_assert(sizeof(struct mp_inst_data) == 80, "mp_inst_data must be 80 bytes");

struct mp_mesh_vert {
    float pos[3];
    float norm[3];
    float uv[2];
};

struct mp_tracer_vert {
    float pos[3];
    float color[4];
    float uv[2];
};

struct mp_mesh_buf {
    struct mp_mesh_vert *verts;
    int count;
    int cap;
};

struct mp_plane {
    float a;
    float b;
    float c;
    float d;
};

struct mp_frustum {
    struct mp_plane p[6];
};

struct mp_gl_state {
    GLint program;
    GLint vao;
    GLint vbo;
    GLint active_tex;
    GLint tex0;
    GLint blend_src_rgb;
    GLint blend_dst_rgb;
    GLint blend_src_a;
    GLint blend_dst_a;
    GLboolean blend;
    GLboolean depth_test;
    GLboolean depth_mask;
    GLboolean cull_face;
};

struct mp_draw_env {
    const float *view_proj;
    struct rs_vec3 cam_pos;
    struct rs_vec3 sun_dir;
    struct rs_vec3 sun_color;
    float t;
    float haze_scale;
};

struct mp_fleet_counts {
    int red_near;
    int red_mid;
    int blue_near;
    int blue_mid;
    int far_count;
};

/* File-scope GL-thread scratch buffers avoid per-frame heap allocs and stack pressure. */
struct mp_fleet_scratch {
    struct mp_inst_data red_batch[RS_MP_MAX_PLAYERS];
    struct mp_inst_data red_mid[RS_MP_MAX_PLAYERS];
    struct mp_inst_data blue_batch[RS_MP_MAX_PLAYERS];
    struct mp_inst_data blue_mid[RS_MP_MAX_PLAYERS];
    struct mp_inst_data far_batch[RS_MP_MAX_PLAYERS];
    struct mp_inst_data drone_batch[RS_MP_MAX_DRONES];
    struct mp_tracer_vert tracer_verts[MP_TRACER_MAX_VERTS];
};

static struct mp_fleet_scratch g_mp_scratch;

/* ---- GLSL 330 Core Shaders (chunked <= 1,800 bytes for -Woverlength-strings) ---- */

static const GLchar *const k_inst_vs[] = {
    "#version 330 core\n"
    "layout(location=0) in vec3 aPos;\n"
    "layout(location=1) in vec3 aNorm;\n"
    "layout(location=2) in vec2 aUV;\n"
    "layout(location=8) in vec4 aInst0;\n"
    "layout(location=9) in vec4 aInst1;\n"
    "layout(location=10) in vec4 aInst2;\n"
    "layout(location=11) in vec4 aInst3;\n"
    "layout(location=12) in vec4 aInstTint;\n"
    "uniform mat4 uViewProj;\n"
    "out vec3 vWorld;\n"
    "out vec3 vNormal;\n"
    "out vec2 vUV;\n"
    "out vec4 vTint;\n"
    "void main() {\n"
    "    mat4 model = mat4(aInst0, aInst1, aInst2, aInst3);\n"
    "    vec4 wp = model * vec4(aPos, 1.0);\n"
    "    vWorld = wp.xyz;\n"
    "    vNormal = mat3(model) * aNorm;\n"
    "    vUV = aUV;\n"
    "    vTint = aInstTint;\n"
    "    gl_Position = uViewProj * wp;\n"
    "}\n"
};

static const GLchar *const k_inst_fs[] = {
    "#version 330 core\n"
    "in vec3 vWorld;\n"
    "in vec3 vNormal;\n"
    "in vec2 vUV;\n"
    "in vec4 vTint;\n"
    "layout(location=0) out vec4 fragColor;\n"
    "uniform vec3 uCameraPos, uSunDir, uSunColor;\n"
    "uniform float uHazeScale, uTime, uMetallic, uRoughness;\n"
    "uniform vec4 uBaseColor;\n"
    "uniform int uHasBaseTex;\n"
    "uniform sampler2D uBaseTex;\n"
    "const float PI = 3.14159265;\n"
    "void main() {\n"
    "    vec4 base = uBaseColor;\n"
    "    if (uHasBaseTex != 0) {\n"
    "        vec4 tx = texture(uBaseTex, vUV);\n"
    "        tx.rgb = mix(tx.rgb / 12.92,\n"
    "                     pow((tx.rgb + 0.055) / 1.055, vec3(2.4)),\n"
    "                     step(vec3(0.04045), tx.rgb));\n"
    "        base *= tx;\n"
    "    }\n"
    "    if (base.a < 0.15) discard;\n"
    "    vec3 albedo = base.rgb * vTint.rgb;\n"
    "    vec3 n = normalize(vNormal);\n"
    "    if (!gl_FrontFacing) n = -n;\n"
    "    vec3 toEye = uCameraPos - vWorld;\n"
    "    float dist = length(toEye);\n"
    "    vec3 v = toEye / max(dist, 1e-4);\n"
    "    vec3 l = normalize(uSunDir);\n"
    "    vec3 h = normalize(v + l + n * 1e-5);\n",
    "    float nl = max(dot(n, l), 0.0);\n"
    "    float nv = max(dot(n, v), 0.001);\n"
    "    float nh = max(dot(n, h), 0.0);\n"
    "    float hv = max(dot(h, v), 0.0);\n"
    "    float rough = clamp(uRoughness, 0.12, 0.95);\n"
    "    float metal = clamp(uMetallic, 0.0, 1.0);\n"
    "    float a = rough * rough, a2 = a * a;\n"
    "    float dDen = nh * nh * (a2 - 1.0) + 1.0;\n"
    "    float dSpec = a2 / max(PI * dDen * dDen, 1e-5);\n"
    "    float xF = clamp(1.0 - hv, 0.0, 1.0);\n"
    "    float fres = xF * xF * xF * xF * xF;\n"
    "    vec3 f0 = mix(vec3(0.04), albedo, metal);\n"
    "    vec3 F = f0 + (1.0 - f0) * fres;\n"
    "    vec3 diff = (1.0 - F) * (1.0 - metal) * albedo / PI;\n"
    "    vec3 spec = F * dSpec * 0.25;\n"
    "    float cDen = nh * nh * (0.012 - 1.0) + 1.0;\n"
    "    float coat = 0.36 * (1.0 - 0.55 * rough) * (0.012 / max(PI * cDen * cDen, 1e-5)) * (0.04 + 0.96 * fres);\n"
    "    vec3 direct = (diff + spec + vec3(coat)) * uSunColor * nl;\n"
    "    float hemi = n.y * 0.5 + 0.5;\n"
    "    vec3 skyFill = mix(vec3(0.14, 0.15, 0.12), vec3(0.32, 0.48, 0.72), hemi);\n"
    "    float xR = clamp(1.0 - nv, 0.0, 1.0);\n"
    "    float rim = xR * xR * xR * xR;\n"
    "    vec3 envS = mix(vec3(0.18, 0.22, 0.26), vec3(0.56, 0.70, 0.88), hemi);\n"
    "    vec3 amb = albedo * (1.0 - 0.7 * metal) * skyFill * 0.54 +\n"
    "               envS * (f0 + (1.0 - f0) * rim) * (1.0 - 0.65 * rough) * 0.42;\n"
    "    vec3 boostRim = vTint.a * 0.22 * rim * uSunColor * (0.85 + 0.15 * sin(uTime * 14.0));\n"
    "    float hazeMul = max(uHazeScale > 0.01 ? uHazeScale : 1.0, 0.2);\n"
    "    float midY = max((uCameraPos.y + vWorld.y) * 0.5, 0.0);\n"
    "    float hFog = exp(-midY * 0.0068);\n"
    "    float fog = 1.0 - exp(-max(dist - 28.0, 0.0) * 0.00028 * (0.62 + 0.52 * hFog) * hazeMul);\n"
    "    vec3 hor = mix(vec3(0.48, 0.68, 0.88), vec3(0.88, 0.60, 0.38), clamp(uSunColor.r * 0.12, 0.0, 1.0));\n"
    "    vec3 air = mix(hor * vec3(0.55, 0.72, 0.86), hor * vec3(0.84, 0.86, 0.90), 0.35 + 0.18 * hFog);\n"
    "    fragColor = vec4(mix(direct + amb + boostRim, air, clamp(fog, 0.0, 0.88)), 1.0);\n"
    "}\n"
};

static const GLchar *const k_drone_vs[] = {
    "#version 330 core\n"
    "layout(location=0) in vec3 aPos;\n"
    "layout(location=1) in vec3 aNorm;\n"
    "layout(location=2) in vec2 aUV;\n"
    "layout(location=8) in vec4 aInst0;\n"
    "layout(location=9) in vec4 aInst1;\n"
    "layout(location=10) in vec4 aInst2;\n"
    "layout(location=11) in vec4 aInst3;\n"
    "layout(location=12) in vec4 aInstTint;\n"
    "uniform mat4 uViewProj;\n"
    "out vec3 vWorld;\n"
    "out vec3 vNormal;\n"
    "out vec2 vUV;\n"
    "out vec4 vTint;\n"
    "void main() {\n"
    "    mat4 model = mat4(aInst0, aInst1, aInst2, aInst3);\n"
    "    vec4 wp = model * vec4(aPos, 1.0);\n"
    "    vWorld = wp.xyz;\n"
    "    vNormal = mat3(model) * aNorm;\n"
    "    vUV = aUV;\n"
    "    vTint = aInstTint;\n"
    "    gl_Position = uViewProj * wp;\n"
    "}\n"
};

static const GLchar *const k_drone_fs[] = {
    "#version 330 core\n"
    "in vec3 vWorld;\n"
    "in vec3 vNormal;\n"
    "in vec2 vUV;\n"
    "in vec4 vTint;\n"
    "layout(location=0) out vec4 fragColor;\n"
    "uniform vec3 uCameraPos, uSunDir, uSunColor;\n"
    "uniform float uHazeScale, uTime;\n"
    "void main() {\n"
    "    vec3 n = normalize(vNormal);\n"
    "    if (!gl_FrontFacing) n = -n;\n"
    "    vec3 toEye = uCameraPos - vWorld;\n"
    "    float dist = length(toEye);\n"
    "    vec3 v = toEye / max(dist, 1e-4);\n"
    "    vec3 l = normalize(uSunDir);\n"
    "    vec3 h = normalize(v + l + n * 1e-5);\n"
    "    float nl = max(dot(n, l), 0.0);\n"
    "    float nv = max(dot(n, v), 0.001);\n"
    "    float nh = max(dot(n, h), 0.0);\n"
    "    float rim = pow(clamp(1.0 - nv, 0.0, 1.0), 3.5);\n"
    "    vec3 armor = mix(vec3(0.16, 0.19, 0.24), vTint.rgb * 0.42, 0.26);\n"
    "    float nhS = max(nh, 1e-4);\n"
    "    float spec = pow(nhS, 42.0) * 1.15 + pow(nhS, 160.0) * 1.4;\n"
    "    float hemi = n.y * 0.5 + 0.5;\n"
    "    vec3 skyFill = mix(vec3(0.12, 0.14, 0.16), vec3(0.36, 0.52, 0.78), hemi);\n"
    "    vec3 lit = armor * (uSunColor * nl * 0.42 + skyFill * 0.58) +\n"
    "               mix(vec3(0.85), vTint.rgb, 0.4) * spec * uSunColor * nl +\n"
    "               vTint.rgb * rim * 0.55;\n"
    "    float pulse = 0.82 + 0.18 * sin(uTime * 7.5 + vTint.a * 6.28318);\n"
    "    float tipGlow = smoothstep(0.55, 0.90, vUV.x) * (1.0 - smoothstep(0.92, 0.98, vUV.x));\n"
    "    float coreGlow = smoothstep(0.92, 0.99, vUV.x);\n"
    "    vec3 emissive = vTint.rgb * (tipGlow * 2.4 * pulse + coreGlow * 4.2);\n"
    "    vec3 col = mix(lit, emissive, clamp(tipGlow * 0.78 + coreGlow, 0.0, 1.0));\n"
    "    float hazeMul = max(uHazeScale > 0.01 ? uHazeScale : 1.0, 0.2);\n"
    "    float midY = max((uCameraPos.y + vWorld.y) * 0.5, 0.0);\n"
    "    float hFog = exp(-midY * 0.0068);\n"
    "    float fog = 1.0 - exp(-max(dist - 28.0, 0.0) * 0.00028 * (0.62 + 0.52 * hFog) * hazeMul);\n"
    "    vec3 hor = mix(vec3(0.48, 0.68, 0.88), vec3(0.88, 0.60, 0.38), clamp(uSunColor.r * 0.12, 0.0, 1.0));\n"
    "    vec3 air = mix(hor * vec3(0.55, 0.72, 0.86), hor * vec3(0.84, 0.86, 0.90), 0.35 + 0.18 * hFog);\n"
    "    fragColor = vec4(mix(col, air, clamp(fog * (1.0 - 0.55 * coreGlow), 0.0, 0.82)), 1.0);\n"
    "}\n"
};

static const GLchar *const k_tracer_vs[] = {
    "#version 330 core\n"
    "layout(location=0) in vec3 aPos;\n"
    "layout(location=1) in vec4 aColor;\n"
    "layout(location=2) in vec2 aUV;\n"
    "uniform mat4 uViewProj;\n"
    "out vec4 vColor;\n"
    "out vec2 vUV;\n"
    "void main() {\n"
    "    vColor = aColor;\n"
    "    vUV = aUV;\n"
    "    gl_Position = uViewProj * vec4(aPos, 1.0);\n"
    "}\n"
};

static const GLchar *const k_tracer_fs[] = {
    "#version 330 core\n"
    "in vec4 vColor;\n"
    "in vec2 vUV;\n"
    "layout(location=0) out vec4 fragColor;\n"
    "void main() {\n"
    "    float y2 = vUV.y * vUV.y;\n"
    "    float core = exp(-5.2 * y2);\n"
    "    float halo = exp(-1.6 * y2);\n"
    "    float along = smoothstep(0.0, 0.78, vUV.x) * (1.0 - 0.22 * smoothstep(0.92, 1.0, vUV.x));\n"
    "    float intensity = (0.35 * halo + 0.90 * core) * along;\n"
    "    float peak = max(vColor.r, max(vColor.g, vColor.b));\n"
    "    vec3 col = mix(vColor.rgb, vec3(1.0, 0.97, 0.90) * peak, core * 0.55);\n"
    "    fragColor = vec4(col * intensity, clamp(vColor.a * intensity, 0.0, 1.0));\n"
    "}\n"
};

/* ---- Utility helpers ---- */

static float mp_clampf(float v, float lo, float hi)
{
    return fminf(hi, fmaxf(lo, v));
}

static GLuint mp_compile_shader(const char *name, GLenum type,
                                const GLchar *const *parts, GLsizei count)
{
    GLuint shader = glCreateShader(type);
    if (!shader) return 0u;
    glShaderSource(shader, count, parts, NULL);
    glCompileShader(shader);
    GLint ok = GL_FALSE;
    glGetShaderiv(shader, GL_COMPILE_STATUS, &ok);
    if (ok == GL_TRUE) return shader;
    char log[1024] = {0};
    glGetShaderInfoLog(shader, (GLsizei)sizeof(log), NULL, log);
    fprintf(stderr, "Redshift MP GPU: %s %s shader error: %s\n",
            name, type == GL_VERTEX_SHADER ? "vertex" : "fragment", log);
    glDeleteShader(shader);
    return 0u;
}

static GLuint mp_link_program(const char *name,
                              const GLchar *const *vs_parts, GLsizei vs_count,
                              const GLchar *const *fs_parts, GLsizei fs_count)
{
    GLuint vs = mp_compile_shader(name, GL_VERTEX_SHADER, vs_parts, vs_count);
    GLuint fs = mp_compile_shader(name, GL_FRAGMENT_SHADER, fs_parts, fs_count);
    GLuint prog = (vs && fs) ? glCreateProgram() : 0u;
    GLint ok = GL_FALSE;
    if (prog) {
        glAttachShader(prog, vs);
        glAttachShader(prog, fs);
        glLinkProgram(prog);
        glGetProgramiv(prog, GL_LINK_STATUS, &ok);
    }
    if (vs) glDeleteShader(vs);
    if (fs) glDeleteShader(fs);
    if (ok == GL_TRUE) return prog;
    if (prog) {
        char log[1024] = {0};
        glGetProgramInfoLog(prog, (GLsizei)sizeof(log), NULL, log);
        fprintf(stderr, "Redshift MP GPU: %s link error: %s\n", name, log);
        glDeleteProgram(prog);
    }
    return 0u;
}

static void mp_gl_save(struct mp_gl_state *st)
{
    glGetIntegerv(GL_CURRENT_PROGRAM, &st->program);
    glGetIntegerv(GL_VERTEX_ARRAY_BINDING, &st->vao);
    glGetIntegerv(GL_ARRAY_BUFFER_BINDING, &st->vbo);
    glGetIntegerv(GL_ACTIVE_TEXTURE, &st->active_tex);
    glActiveTexture(GL_TEXTURE0);
    glGetIntegerv(GL_TEXTURE_BINDING_2D, &st->tex0);
    glActiveTexture((GLenum)st->active_tex);
    glGetIntegerv(GL_BLEND_SRC_RGB, &st->blend_src_rgb);
    glGetIntegerv(GL_BLEND_DST_RGB, &st->blend_dst_rgb);
    glGetIntegerv(GL_BLEND_SRC_ALPHA, &st->blend_src_a);
    glGetIntegerv(GL_BLEND_DST_ALPHA, &st->blend_dst_a);
    st->blend = glIsEnabled(GL_BLEND);
    st->depth_test = glIsEnabled(GL_DEPTH_TEST);
    glGetBooleanv(GL_DEPTH_WRITEMASK, &st->depth_mask);
    st->cull_face = glIsEnabled(GL_CULL_FACE);
}

static void mp_gl_set_cap(GLenum cap, GLboolean enabled)
{
    if (enabled == GL_TRUE) glEnable(cap);
    else glDisable(cap);
}

static void mp_gl_restore(const struct mp_gl_state *st)
{
    glActiveTexture(GL_TEXTURE0);
    glBindTexture(GL_TEXTURE_2D, (GLuint)st->tex0);
    glActiveTexture((GLenum)st->active_tex);
    glBindVertexArray((GLuint)st->vao);
    glBindBuffer(GL_ARRAY_BUFFER, (GLuint)st->vbo);
    glUseProgram((GLuint)st->program);
    glBlendFuncSeparate((GLenum)st->blend_src_rgb, (GLenum)st->blend_dst_rgb,
                        (GLenum)st->blend_src_a, (GLenum)st->blend_dst_a);
    mp_gl_set_cap(GL_BLEND, st->blend);
    mp_gl_set_cap(GL_DEPTH_TEST, st->depth_test);
    glDepthMask(st->depth_mask);
    mp_gl_set_cap(GL_CULL_FACE, st->cull_face);
}

/* ---- Procedural Mesh Builders (Far Biplane = 36 tris, Quad-Wing Drone = 48 tris) ---- */

static void mp_push_tri(struct mp_mesh_buf *b, struct rs_vec3 p0,
                        struct rs_vec3 p1, struct rs_vec3 p2, float u, float v)
{
    if (b->count + 3 > b->cap) return;
    struct rs_vec3 e1 = rs_v3_sub(p1, p0);
    struct rs_vec3 e2 = rs_v3_sub(p2, p0);
    struct rs_vec3 n = rs_v3_norm(rs_v3_cross(e1, e2));
    const struct rs_vec3 pts[3] = {p0, p1, p2};
    for (int i = 0; i < 3; ++i) {
        b->verts[b->count++] = (struct mp_mesh_vert){
            .pos = {pts[i].x, pts[i].y, pts[i].z},
            .norm = {n.x, n.y, n.z},
            .uv = {u, v},
        };
    }
}

static void mp_push_tri_oriented(struct mp_mesh_buf *b, struct rs_vec3 p0,
                                 struct rs_vec3 p1, struct rs_vec3 p2,
                                 bool flip, float u, float v)
{
    if (flip) mp_push_tri(b, p0, p2, p1, u, v);
    else mp_push_tri(b, p0, p1, p2, u, v);
}

static void mp_push_quad(struct mp_mesh_buf *b, struct rs_vec3 p0, struct rs_vec3 p1,
                         struct rs_vec3 p2, struct rs_vec3 p3, float u, float v)
{
    mp_push_tri(b, p0, p1, p2, u, v);
    mp_push_tri(b, p0, p2, p3, u, v);
}

static void mp_push_quad_oriented(struct mp_mesh_buf *b, struct rs_vec3 p0,
                                  struct rs_vec3 p1, struct rs_vec3 p2,
                                  struct rs_vec3 p3, bool flip, float u, float v)
{
    mp_push_tri_oriented(b, p0, p1, p2, flip, u, v);
    mp_push_tri_oriented(b, p0, p2, p3, flip, u, v);
}

/* Diamond airfoil wing spanning [-half_span, +half_span] along X (8 triangles). */
static void mp_push_airfoil(struct mp_mesh_buf *b, float half_span, float y_mid,
                            float half_t, float z_back, float z_front, float u)
{
    float zm = z_back + 0.65f * (z_front - z_back);
    struct rs_vec3 fl = rs_v3(-half_span, y_mid, z_front);
    struct rs_vec3 fr = rs_v3(half_span, y_mid, z_front);
    struct rs_vec3 tl = rs_v3(-half_span, y_mid + half_t, zm);
    struct rs_vec3 tr = rs_v3(half_span, y_mid + half_t, zm);
    struct rs_vec3 bl = rs_v3(-half_span, y_mid, z_back);
    struct rs_vec3 br = rs_v3(half_span, y_mid, z_back);
    struct rs_vec3 dl = rs_v3(-half_span, y_mid - half_t, zm);
    struct rs_vec3 dr = rs_v3(half_span, y_mid - half_t, zm);
    mp_push_quad(b, fl, fr, tr, tl, u, 0.5f);
    mp_push_quad(b, tl, tr, br, bl, u, 0.5f);
    mp_push_quad(b, bl, br, dr, dl, u, 0.5f);
    mp_push_quad(b, dl, dr, fr, fl, u, 0.5f);
}

/* Sleek biplane silhouette: 8 fuselage + 8 upper wing + 8 lower wing + 8 tail + 4 fin = 36 tris. */
static int mp_build_far_biplane(struct mp_mesh_vert *verts, int cap)
{
    struct mp_mesh_buf b = {.verts = verts, .count = 0, .cap = cap};
    struct rs_vec3 nose = rs_v3(0.0f, 0.06f, 2.65f);
    struct rs_vec3 tail = rs_v3(0.0f, 0.12f, -3.55f);
    struct rs_vec3 top = rs_v3(0.0f, 0.62f, 0.40f);
    struct rs_vec3 rgt = rs_v3(0.54f, 0.04f, 0.40f);
    struct rs_vec3 bot = rs_v3(0.0f, -0.50f, 0.40f);
    struct rs_vec3 lft = rs_v3(-0.54f, 0.04f, 0.40f);
    mp_push_tri(&b, nose, rgt, top, 0.0f, 0.0f);
    mp_push_tri(&b, nose, top, lft, 0.0f, 0.0f);
    mp_push_tri(&b, nose, lft, bot, 0.0f, 0.0f);
    mp_push_tri(&b, nose, bot, rgt, 0.0f, 0.0f);
    mp_push_tri(&b, tail, top, rgt, 0.0f, 0.0f);
    mp_push_tri(&b, tail, lft, top, 0.0f, 0.0f);
    mp_push_tri(&b, tail, bot, lft, 0.0f, 0.0f);
    mp_push_tri(&b, tail, rgt, bot, 0.0f, 0.0f);
    mp_push_airfoil(&b, 4.70f, 0.98f, 0.11f, -0.55f, 0.95f, 0.25f);
    mp_push_airfoil(&b, 4.10f, -0.34f, 0.10f, -0.75f, 0.65f, 0.25f);
    mp_push_airfoil(&b, 1.65f, 0.18f, 0.06f, -3.55f, -2.68f, 0.25f);
    struct rs_vec3 rf_r = rs_v3(0.06f, 0.16f, -2.25f);
    struct rs_vec3 rb_r = rs_v3(0.04f, 0.14f, -3.55f);
    struct rs_vec3 rf_l = rs_v3(-0.06f, 0.16f, -2.25f);
    struct rs_vec3 rb_l = rs_v3(-0.04f, 0.14f, -3.55f);
    struct rs_vec3 tf = rs_v3(0.0f, 1.18f, -3.08f);
    struct rs_vec3 tb = rs_v3(0.0f, 1.34f, -3.58f);
    mp_push_quad(&b, rf_r, rb_r, tb, tf, 0.5f, 0.5f);
    mp_push_quad(&b, rb_l, rf_l, tf, tb, 0.5f, 0.5f);
    return b.count;
}

static struct rs_vec3 mp_mir(float x, float y, float z, float sx, float sy)
{
    return rs_v3(x * sx, y * sy, z);
}

/* One swept quad-wing blade (6 tris armor + 2 tris glowing wingtip emitter = 8 tris). */
static void mp_push_drone_wing(struct mp_mesh_buf *b, float sx, float sy)
{
    bool flip = (sx * sy) < 0.0f;
    struct rs_vec3 r_le = mp_mir(0.28f, 0.12f, 0.32f, sx, sy);
    struct rs_vec3 r_te = mp_mir(0.26f, 0.10f, -0.92f, sx, sy);
    struct rs_vec3 r_hi = mp_mir(0.28f, 0.20f, -0.22f, sx, sy);
    struct rs_vec3 t_le = mp_mir(1.52f, 0.56f, -0.42f, sx, sy);
    struct rs_vec3 t_te = mp_mir(1.52f, 0.54f, -1.08f, sx, sy);
    struct rs_vec3 t_hi = mp_mir(1.52f, 0.62f, -0.72f, sx, sy);
    mp_push_quad_oriented(b, r_le, t_le, t_hi, r_hi, flip, 0.08f, 0.5f);
    mp_push_quad_oriented(b, r_hi, t_hi, t_te, r_te, flip, 0.08f, 0.5f);
    mp_push_quad_oriented(b, r_te, t_te, t_le, r_le, flip, 0.08f, 0.5f);
    struct rs_vec3 tip = mp_mir(1.78f, 0.64f, -0.78f, sx, sy);
    mp_push_tri_oriented(b, t_le, tip, t_hi, flip, 0.85f, 1.0f);
    mp_push_tri_oriented(b, t_hi, tip, t_te, flip, 0.85f, 1.0f);
}

/* Futuristic quad-wing interceptor drone: 12 hull + 4 thruster + 32 wings/tips = 48 tris. */
static int mp_build_drone_mesh(struct mp_mesh_vert *verts, int cap)
{
    struct mp_mesh_buf b = {.verts = verts, .count = 0, .cap = cap};
    struct rs_vec3 nose = rs_v3(0.0f, 0.02f, 1.88f);
    struct rs_vec3 m_top = rs_v3(0.0f, 0.36f, 0.16f);
    struct rs_vec3 m_rgt = rs_v3(0.44f, 0.02f, 0.24f);
    struct rs_vec3 m_bot = rs_v3(0.0f, -0.28f, 0.16f);
    struct rs_vec3 m_lft = rs_v3(-0.44f, 0.02f, 0.24f);
    struct rs_vec3 r_top = rs_v3(0.0f, 0.24f, -1.24f);
    struct rs_vec3 r_rgt = rs_v3(0.30f, 0.02f, -1.24f);
    struct rs_vec3 r_bot = rs_v3(0.0f, -0.20f, -1.24f);
    struct rs_vec3 r_lft = rs_v3(-0.30f, 0.02f, -1.24f);
    struct rs_vec3 core = rs_v3(0.0f, 0.02f, -1.68f);
    mp_push_tri(&b, nose, m_rgt, m_top, 0.0f, 1.0f);
    mp_push_tri(&b, nose, m_top, m_lft, 0.0f, 1.0f);
    mp_push_tri(&b, nose, m_lft, m_bot, 0.0f, 1.0f);
    mp_push_tri(&b, nose, m_bot, m_rgt, 0.0f, 1.0f);
    mp_push_quad(&b, m_top, m_rgt, r_rgt, r_top, 0.0f, 0.5f);
    mp_push_quad(&b, m_lft, m_top, r_top, r_lft, 0.0f, 0.5f);
    mp_push_quad(&b, m_bot, m_lft, r_lft, r_bot, 0.0f, 0.5f);
    mp_push_quad(&b, m_rgt, m_bot, r_bot, r_rgt, 0.0f, 0.5f);
    mp_push_tri(&b, core, r_top, r_rgt, 1.0f, 0.0f);
    mp_push_tri(&b, core, r_lft, r_top, 1.0f, 0.0f);
    mp_push_tri(&b, core, r_bot, r_lft, 1.0f, 0.0f);
    mp_push_tri(&b, core, r_rgt, r_bot, 1.0f, 0.0f);
    mp_push_drone_wing(&b, 1.0f, 1.0f);
    mp_push_drone_wing(&b, 1.0f, -1.0f);
    mp_push_drone_wing(&b, -1.0f, 1.0f);
    mp_push_drone_wing(&b, -1.0f, -1.0f);
    return b.count;
}

/* ---- Instance Attribute Binding (locations 8..12, divisor 1) ---- */

static void mp_bind_inst_attribs(void)
{
    const GLsizei stride = (GLsizei)sizeof(struct mp_inst_data);
    for (GLuint k = 0u; k < (GLuint)MP_INST_LOC_COUNT; ++k) {
        GLuint loc = (GLuint)MP_INST_LOC_BASE + k;
        uintptr_t off = (uintptr_t)(k * 4u * sizeof(float));
        glEnableVertexAttribArray(loc);
        glVertexAttribPointer(loc, 4, GL_FLOAT, GL_FALSE, stride, (const void *)off);
        glVertexAttribDivisor(loc, 1u);
    }
}

static void mp_unbind_inst_attribs(void)
{
    for (GLuint k = 0u; k < (GLuint)MP_INST_LOC_COUNT; ++k) {
        GLuint loc = (GLuint)MP_INST_LOC_BASE + k;
        glVertexAttribDivisor(loc, 0u);
        glDisableVertexAttribArray(loc);
    }
}

static bool mp_setup_mesh_vao(GLuint *vao_out, GLuint *vbo_out,
                              const struct mp_mesh_vert *verts,
                              int vert_count, GLuint inst_vbo)
{
    glGenVertexArrays(1, vao_out);
    glGenBuffers(1, vbo_out);
    if (!*vao_out || !*vbo_out) return false;
    glBindVertexArray(*vao_out);
    glBindBuffer(GL_ARRAY_BUFFER, *vbo_out);
    glBufferData(GL_ARRAY_BUFFER,
                 (GLsizeiptr)((size_t)vert_count * sizeof(struct mp_mesh_vert)),
                 verts, GL_STATIC_DRAW);
    const GLsizei stride = (GLsizei)sizeof(struct mp_mesh_vert);
    glEnableVertexAttribArray(0u);
    glVertexAttribPointer(0u, 3, GL_FLOAT, GL_FALSE, stride,
                          (const void *)offsetof(struct mp_mesh_vert, pos));
    glEnableVertexAttribArray(1u);
    glVertexAttribPointer(1u, 3, GL_FLOAT, GL_FALSE, stride,
                          (const void *)offsetof(struct mp_mesh_vert, norm));
    glEnableVertexAttribArray(2u);
    glVertexAttribPointer(2u, 2, GL_FLOAT, GL_FALSE, stride,
                          (const void *)offsetof(struct mp_mesh_vert, uv));
    glBindBuffer(GL_ARRAY_BUFFER, inst_vbo);
    mp_bind_inst_attribs();
    glBindVertexArray(0u);
    return glGetError() == GL_NO_ERROR;
}

static bool mp_setup_tracer_vao(struct rs_mp_gpu *g)
{
    glGenVertexArrays(1, &g->tracer_vao);
    glGenBuffers(1, &g->tracer_vbo);
    if (!g->tracer_vao || !g->tracer_vbo) return false;
    glBindVertexArray(g->tracer_vao);
    glBindBuffer(GL_ARRAY_BUFFER, g->tracer_vbo);
    glBufferData(GL_ARRAY_BUFFER,
                 (GLsizeiptr)((size_t)MP_TRACER_MAX_VERTS * sizeof(struct mp_tracer_vert)),
                 NULL, GL_STREAM_DRAW);
    const GLsizei stride = (GLsizei)sizeof(struct mp_tracer_vert);
    glEnableVertexAttribArray(0u);
    glVertexAttribPointer(0u, 3, GL_FLOAT, GL_FALSE, stride,
                          (const void *)offsetof(struct mp_tracer_vert, pos));
    glEnableVertexAttribArray(1u);
    glVertexAttribPointer(1u, 4, GL_FLOAT, GL_FALSE, stride,
                          (const void *)offsetof(struct mp_tracer_vert, color));
    glEnableVertexAttribArray(2u);
    glVertexAttribPointer(2u, 2, GL_FLOAT, GL_FALSE, stride,
                          (const void *)offsetof(struct mp_tracer_vert, uv));
    glBindVertexArray(0u);
    return glGetError() == GL_NO_ERROR;
}

/* ---- Frustum Extraction (Gribb-Hartmann on Column-Major OpenGL VP) ---- */

static struct mp_plane mp_plane_norm(float a, float b, float c, float d)
{
    float len = sqrtf(a * a + b * b + c * c);
    if (len < 1e-6f) return (struct mp_plane){0.0f, 0.0f, 0.0f, 1.0f};
    float inv = 1.0f / len;
    return (struct mp_plane){a * inv, b * inv, c * inv, d * inv};
}

static void mp_extract_frustum(const float m[16], struct mp_frustum *f)
{
    f->p[0] = mp_plane_norm(m[3] + m[0], m[7] + m[4], m[11] + m[8], m[15] + m[12]);
    f->p[1] = mp_plane_norm(m[3] - m[0], m[7] - m[4], m[11] - m[8], m[15] - m[12]);
    f->p[2] = mp_plane_norm(m[3] + m[1], m[7] + m[5], m[11] + m[9], m[15] + m[13]);
    f->p[3] = mp_plane_norm(m[3] - m[1], m[7] - m[5], m[11] - m[9], m[15] - m[13]);
    f->p[4] = mp_plane_norm(m[3] + m[2], m[7] + m[6], m[11] + m[10], m[15] + m[14]);
    f->p[5] = mp_plane_norm(m[3] - m[2], m[7] - m[6], m[11] - m[10], m[15] - m[14]);
}

static bool mp_sphere_visible(const struct mp_frustum *f, struct rs_vec3 pos, float radius)
{
    for (int i = 0; i < 6; ++i) {
        float dist = f->p[i].a * pos.x + f->p[i].b * pos.y +
                     f->p[i].c * pos.z + f->p[i].d;
        if (dist < -radius) return false;
    }
    return true;
}

/* ---- Instance Packing & 3-Tier LOD Collection ---- */

static void mp_pack_inst(struct mp_inst_data *out, struct rs_vec3 pos,
                         float yaw, float pitch, float roll, float scale,
                         const float tint[4])
{
    float cp = cosf(pitch);
    struct rs_vec3 fwd = rs_v3(sinf(yaw) * cp, sinf(pitch), cosf(yaw) * cp);
    struct rs_basis b = rs_basis_facing(pos, fwd, roll);
    out->col0[0] = b.x.x * scale;
    out->col0[1] = b.x.y * scale;
    out->col0[2] = b.x.z * scale;
    out->col0[3] = 0.0f;
    out->col1[0] = b.y.x * scale;
    out->col1[1] = b.y.y * scale;
    out->col1[2] = b.y.z * scale;
    out->col1[3] = 0.0f;
    out->col2[0] = b.z.x * scale;
    out->col2[1] = b.z.y * scale;
    out->col2[2] = b.z.z * scale;
    out->col2[3] = 0.0f;
    out->col3[0] = b.o.x;
    out->col3[1] = b.o.y;
    out->col3[2] = b.o.z;
    out->col3[3] = 1.0f;
    memcpy(out->tint, tint, sizeof(out->tint));
}

static void mp_player_tint(uint8_t team, bool boosting, bool far_lod, float out[4])
{
    float lift = boosting ? 1.12f : 1.0f;
    if (far_lod) {
        if (team == RS_MP_TEAM_RED) {
            out[0] = 0.92f * lift; out[1] = 0.24f * lift; out[2] = 0.18f * lift;
        } else {
            out[0] = 0.24f * lift; out[1] = 0.56f * lift; out[2] = 0.94f * lift;
        }
    } else if (team == RS_MP_TEAM_RED) {
        out[0] = 1.05f * lift; out[1] = 0.85f * lift; out[2] = 0.82f * lift;
    } else {
        out[0] = 0.76f * lift; out[1] = 0.92f * lift; out[2] = 1.15f * lift;
    }
    out[3] = boosting ? 1.0f : 0.0f;
}

static void mp_push_player_lod(const struct rs_mp_player *p, float dist,
                               bool has_red, bool has_blue,
                               struct rs_mp_net_stats *st,
                               struct mp_fleet_counts *cnt)
{
    bool boosting = (p->flags & RS_MP_PF_BOOSTING) != 0u;
    bool is_red = (p->team == RS_MP_TEAM_RED);
    bool has_model = is_red ? has_red : has_blue;
    bool is_far = (dist >= k_lod_mid_m) || !has_model;
    float tint[4];
    mp_player_tint(p->team, boosting, is_far, tint);
    struct mp_inst_data inst;
    mp_pack_inst(&inst, p->pos, p->yaw, p->pitch, p->roll, 1.0f, tint);
    st->visible_aircraft++;
    if (dist < k_lod_near_m) {
        st->lod_near_count++;
        if (!has_model) g_mp_scratch.far_batch[cnt->far_count++] = inst;
        else if (is_red) g_mp_scratch.red_batch[cnt->red_near++] = inst;
        else g_mp_scratch.blue_batch[cnt->blue_near++] = inst;
    } else if (dist < k_lod_mid_m) {
        st->lod_mid_count++;
        if (!has_model) g_mp_scratch.far_batch[cnt->far_count++] = inst;
        else if (is_red) g_mp_scratch.red_mid[cnt->red_mid++] = inst;
        else g_mp_scratch.blue_mid[cnt->blue_mid++] = inst;
    } else {
        st->lod_far_count++;
        g_mp_scratch.far_batch[cnt->far_count++] = inst;
    }
}

static void mp_collect_aircraft(struct rs_mp_client *c, const struct mp_frustum *fr,
                                struct rs_vec3 cam_pos, bool has_red, bool has_blue,
                                struct mp_fleet_counts *cnt)
{
    for (int i = 0; i < RS_MP_MAX_PLAYERS; ++i) {
        const struct rs_mp_player *p = &c->players[i];
        if (!p->occupied || (uint16_t)i == c->local_slot) continue;
        if ((p->flags & RS_MP_PF_ALIVE) == 0u) continue;
        float dist = rs_v3_len(rs_v3_sub(p->pos, cam_pos));
        if (dist >= k_lod_far_m) continue;
        if (!mp_sphere_visible(fr, p->pos, k_aircraft_radius_m)) continue;
        mp_push_player_lod(p, dist, has_red, has_blue, &c->stats, cnt);
    }
    if (cnt->red_mid > 0) {
        memcpy(&g_mp_scratch.red_batch[cnt->red_near], g_mp_scratch.red_mid,
               (size_t)cnt->red_mid * sizeof(struct mp_inst_data));
    }
    if (cnt->blue_mid > 0) {
        memcpy(&g_mp_scratch.blue_batch[cnt->blue_near], g_mp_scratch.blue_mid,
               (size_t)cnt->blue_mid * sizeof(struct mp_inst_data));
    }
}

static int mp_collect_drones(struct rs_mp_client *c, const struct mp_frustum *fr,
                             struct rs_vec3 cam_pos)
{
    int count = 0;
    for (int i = 0; i < RS_MP_MAX_DRONES; ++i) {
        const struct rs_mp_drone *dr = &c->drones[i];
        if (!dr->active) continue;
        float dist = rs_v3_len(rs_v3_sub(dr->pos, cam_pos));
        if (dist >= k_drone_max_m) continue;
        if (!mp_sphere_visible(fr, dr->pos, k_drone_radius_m)) continue;
        float phase = (float)(dr->drone_idx & 31u) * (1.0f / 32.0f);
        float tint[4];
        if (dr->team == RS_MP_TEAM_RED) {
            tint[0] = 1.08f; tint[1] = 0.36f; tint[2] = 0.12f; tint[3] = phase;
        } else {
            tint[0] = 0.14f; tint[1] = 0.84f; tint[2] = 1.12f; tint[3] = phase;
        }
        mp_pack_inst(&g_mp_scratch.drone_batch[count++], dr->pos,
                     dr->yaw, dr->pitch, dr->roll, 1.0f, tint);
    }
    c->stats.visible_drones = count;
    return count;
}

/* ---- Instanced Draw Passes ---- */

static void mp_set_common_uniforms(GLuint prog, const struct mp_draw_env *env)
{
    glUniformMatrix4fv(glGetUniformLocation(prog, "uViewProj"), 1, GL_FALSE, env->view_proj);
    glUniform3f(glGetUniformLocation(prog, "uCameraPos"),
                env->cam_pos.x, env->cam_pos.y, env->cam_pos.z);
    glUniform3f(glGetUniformLocation(prog, "uSunDir"),
                env->sun_dir.x, env->sun_dir.y, env->sun_dir.z);
    glUniform3f(glGetUniformLocation(prog, "uSunColor"),
                env->sun_color.x, env->sun_color.y, env->sun_color.z);
    glUniform1f(glGetUniformLocation(prog, "uTime"), env->t);
    glUniform1f(glGetUniformLocation(prog, "uHazeScale"), env->haze_scale);
}

static void mp_set_prim_material(GLuint prog, const struct rs_model_gpu *m,
                                 const struct rs_prim_gpu *prim)
{
    glUniform4f(glGetUniformLocation(prog, "uBaseColor"),
                prim->base_color[0], prim->base_color[1],
                prim->base_color[2], prim->base_color[3]);
    glUniform1f(glGetUniformLocation(prog, "uMetallic"), prim->metallic);
    glUniform1f(glGetUniformLocation(prog, "uRoughness"), prim->roughness);
    bool has_tex = (prim->base_tex >= 0 && prim->base_tex < m->tex_count &&
                    m->textures[prim->base_tex] != 0u);
    glUniform1i(glGetUniformLocation(prog, "uHasBaseTex"), has_tex ? 1 : 0);
    glActiveTexture(GL_TEXTURE0);
    glBindTexture(GL_TEXTURE_2D, has_tex ? m->textures[prim->base_tex] : 0u);
    glUniform1i(glGetUniformLocation(prog, "uBaseTex"), 0);
}

static void mp_draw_model_instanced(struct rs_mp_gpu *g, const struct rs_model_gpu *m,
                                    const struct mp_inst_data *batch,
                                    int near_count, int mid_count,
                                    uint64_t *draws_io, uint64_t *tris_io)
{
    int total = near_count + mid_count;
    if (!m || !m->uploaded || total <= 0) return;
    glBindBuffer(GL_ARRAY_BUFFER, g->inst_vbo);
    glBufferSubData(GL_ARRAY_BUFFER, 0,
                    (GLsizeiptr)((size_t)total * sizeof(struct mp_inst_data)), batch);
    for (int i = 0; i < m->prim_count; ++i) {
        const struct rs_prim_gpu *prim = &m->prims[i];
        int inst_n = (prim->draw_count >= (uint32_t)MP_MID_PRIM_MIN_VERTS) ? total : near_count;
        if (!prim->vao || prim->draw_count == 0u || inst_n <= 0) continue;
        mp_set_prim_material(g->inst_program, m, prim);
        glBindVertexArray(prim->vao);
        glBindBuffer(GL_ARRAY_BUFFER, g->inst_vbo);
        mp_bind_inst_attribs();
        if (prim->indexed) {
            glDrawElementsInstanced(GL_TRIANGLES, (GLsizei)prim->draw_count,
                                    GL_UNSIGNED_INT, NULL, (GLsizei)inst_n);
        } else {
            glDrawArraysInstanced(GL_TRIANGLES, 0, (GLsizei)prim->draw_count,
                                  (GLsizei)inst_n);
        }
        mp_unbind_inst_attribs();
        if (draws_io) *draws_io += 1u;
        if (tris_io) *tris_io += ((uint64_t)prim->draw_count / 3u) * (uint64_t)inst_n;
    }
}

static void mp_draw_far_batch(struct rs_mp_gpu *g, int count,
                              uint64_t *draws_io, uint64_t *tris_io)
{
    if (count <= 0 || g->far_vert_count <= 0) return;
    glUniform4f(glGetUniformLocation(g->inst_program, "uBaseColor"), 1.0f, 1.0f, 1.0f, 1.0f);
    glUniform1f(glGetUniformLocation(g->inst_program, "uMetallic"), 0.25f);
    glUniform1f(glGetUniformLocation(g->inst_program, "uRoughness"), 0.34f);
    glUniform1i(glGetUniformLocation(g->inst_program, "uHasBaseTex"), 0);
    glBindBuffer(GL_ARRAY_BUFFER, g->inst_vbo);
    glBufferSubData(GL_ARRAY_BUFFER, 0,
                    (GLsizeiptr)((size_t)count * sizeof(struct mp_inst_data)),
                    g_mp_scratch.far_batch);
    glBindVertexArray(g->far_vao);
    glDrawArraysInstanced(GL_TRIANGLES, 0, g->far_vert_count, (GLsizei)count);
    if (draws_io) *draws_io += 1u;
    if (tris_io) *tris_io += ((uint64_t)g->far_vert_count / 3u) * (uint64_t)count;
}

static void mp_draw_drone_batch(struct rs_mp_gpu *g, const struct mp_draw_env *env,
                                int count, uint64_t *draws_io, uint64_t *tris_io)
{
    if (count <= 0 || g->drone_vert_count <= 0) return;
    glUseProgram(g->drone_program);
    mp_set_common_uniforms(g->drone_program, env);
    glBindBuffer(GL_ARRAY_BUFFER, g->drone_inst_vbo);
    glBufferSubData(GL_ARRAY_BUFFER, 0,
                    (GLsizeiptr)((size_t)count * sizeof(struct mp_inst_data)),
                    g_mp_scratch.drone_batch);
    glBindVertexArray(g->drone_vao);
    glDrawArraysInstanced(GL_TRIANGLES, 0, g->drone_vert_count, (GLsizei)count);
    if (draws_io) *draws_io += 1u;
    if (tris_io) *tris_io += ((uint64_t)g->drone_vert_count / 3u) * (uint64_t)count;
}

/* ---- Tracer Ribbon Builder ---- */

static void mp_emit_tracer_quad(struct mp_tracer_vert *dst,
                                const struct rs_mp_tracer *tr,
                                struct rs_vec3 cam_fwd)
{
    float speed = rs_v3_len(tr->vel);
    struct rs_vec3 dir = speed > 1e-3f
        ? rs_v3_mul(tr->vel, 1.0f / speed)
        : rs_v3(0.0f, 0.0f, 1.0f);
    float streak_len = mp_clampf(speed * 0.045f, 8.0f, 32.0f);
    struct rs_vec3 head = tr->pos;
    struct rs_vec3 tail = rs_v3_mad(head, dir, -streak_len);
    struct rs_vec3 side = rs_v3_cross(dir, cam_fwd);
    if (rs_v3_len(side) < 1e-4f) {
        struct rs_vec3 alt = fabsf(dir.y) < 0.9f ? rs_v3(0.0f, 1.0f, 0.0f) : rs_v3(1.0f, 0.0f, 0.0f);
        side = rs_v3_cross(dir, alt);
    }
    side = rs_v3_mul(rs_v3_norm(side), 0.34f);
    float fade = (tr->max_life > 1e-4f) ? mp_clampf(tr->life / tr->max_life, 0.0f, 1.0f) : 1.0f;
    float col[4];
    if (tr->team == RS_MP_TEAM_RED) {
        col[0] = 3.80f; col[1] = 1.15f; col[2] = 0.32f; col[3] = fade;
    } else {
        col[0] = 0.42f; col[1] = 2.25f; col[2] = 3.90f; col[3] = fade;
    }
    struct rs_vec3 p0 = rs_v3_sub(tail, side);
    struct rs_vec3 p1 = rs_v3_add(tail, side);
    struct rs_vec3 p2 = rs_v3_add(head, side);
    struct rs_vec3 p3 = rs_v3_sub(head, side);
    const struct rs_vec3 corners[6] = {p0, p1, p2, p0, p2, p3};
    const float uvs[6][2] = {
        {0.0f, -1.0f}, {0.0f, 1.0f}, {1.0f, 1.0f},
        {0.0f, -1.0f}, {1.0f, 1.0f}, {1.0f, -1.0f},
    };
    for (int i = 0; i < 6; ++i) {
        dst[i] = (struct mp_tracer_vert){
            .pos = {corners[i].x, corners[i].y, corners[i].z},
            .color = {col[0], col[1], col[2], col[3]},
            .uv = {uvs[i][0], uvs[i][1]},
        };
    }
}

/* ---- Cleanup helpers ---- */

static void mp_del_prog(unsigned int *id)
{
    if (*id) glDeleteProgram(*id);
    *id = 0u;
}

static void mp_del_vao(unsigned int *id)
{
    if (*id) glDeleteVertexArrays(1, id);
    *id = 0u;
}

static void mp_del_vbo(unsigned int *id)
{
    if (*id) glDeleteBuffers(1, id);
    *id = 0u;
}

/* ---- Public API ---- */

bool rs_mp_gpu_init(struct rs_mp_gpu *g)
{
    if (!g || !glCreateShader || !glGenVertexArrays) return false;
    *g = (struct rs_mp_gpu){0};
    struct mp_gl_state saved;
    mp_gl_save(&saved);
    g->inst_program = mp_link_program("mp_inst", k_inst_vs, 1, k_inst_fs, 2);
    g->drone_program = mp_link_program("mp_drone", k_drone_vs, 1, k_drone_fs, 1);
    g->tracer_program = mp_link_program("mp_tracer", k_tracer_vs, 1, k_tracer_fs, 1);
    if (!g->inst_program || !g->drone_program || !g->tracer_program) {
        mp_gl_restore(&saved);
        rs_mp_gpu_free(g);
        return false;
    }
    glGenBuffers(1, &g->inst_vbo);
    glBindBuffer(GL_ARRAY_BUFFER, g->inst_vbo);
    glBufferData(GL_ARRAY_BUFFER,
                 (GLsizeiptr)((size_t)RS_MP_MAX_PLAYERS * sizeof(struct mp_inst_data)),
                 NULL, GL_STREAM_DRAW);
    glGenBuffers(1, &g->drone_inst_vbo);
    glBindBuffer(GL_ARRAY_BUFFER, g->drone_inst_vbo);
    glBufferData(GL_ARRAY_BUFFER,
                 (GLsizeiptr)((size_t)RS_MP_MAX_DRONES * sizeof(struct mp_inst_data)),
                 NULL, GL_STREAM_DRAW);
    struct mp_mesh_vert far_verts[MP_FAR_MAX_VERTS];
    struct mp_mesh_vert drone_verts[MP_DRONE_MAX_VERTS];
    g->far_vert_count = mp_build_far_biplane(far_verts, MP_FAR_MAX_VERTS);
    g->drone_vert_count = mp_build_drone_mesh(drone_verts, MP_DRONE_MAX_VERTS);
    bool ok = g->inst_vbo && g->drone_inst_vbo &&
              mp_setup_mesh_vao(&g->far_vao, &g->far_vbo, far_verts, g->far_vert_count, g->inst_vbo) &&
              mp_setup_mesh_vao(&g->drone_vao, &g->drone_vbo, drone_verts, g->drone_vert_count, g->drone_inst_vbo) &&
              mp_setup_tracer_vao(g);
    mp_gl_restore(&saved);
    if (!ok) {
        rs_mp_gpu_free(g);
        return false;
    }
    g->initialized = true;
    return true;
}

void rs_mp_gpu_free(struct rs_mp_gpu *g)
{
    if (!g) return;
    mp_del_prog(&g->inst_program);
    mp_del_prog(&g->drone_program);
    mp_del_prog(&g->tracer_program);
    mp_del_vao(&g->drone_vao);
    mp_del_vao(&g->far_vao);
    mp_del_vao(&g->tracer_vao);
    mp_del_vbo(&g->inst_vbo);
    mp_del_vbo(&g->drone_vbo);
    mp_del_vbo(&g->drone_inst_vbo);
    mp_del_vbo(&g->far_vbo);
    mp_del_vbo(&g->tracer_vbo);
    *g = (struct rs_mp_gpu){0};
}

void rs_mp_gpu_draw_fleet(struct rs_mp_gpu *g, struct rs_mp_client *c,
                          const struct rs_model_gpu *red_model,
                          const struct rs_model_gpu *blue_model,
                          const float view_proj[16], struct rs_vec3 cam_pos,
                          struct rs_vec3 cam_fwd, struct rs_vec3 sun_dir,
                          struct rs_vec3 sun_color, float t, float haze_scale,
                          uint64_t *draw_calls_io, uint64_t *triangles_io)
{
    (void)cam_fwd;
    if (!g || !g->initialized || !c || !view_proj) return;
    c->stats.visible_aircraft = 0;
    c->stats.visible_drones = 0;
    c->stats.lod_near_count = 0;
    c->stats.lod_mid_count = 0;
    c->stats.lod_far_count = 0;
    struct mp_frustum fr;
    mp_extract_frustum(view_proj, &fr);
    bool has_red = (red_model != NULL && red_model->uploaded);
    bool has_blue = (blue_model != NULL && blue_model->uploaded);
    struct mp_fleet_counts cnt = {0};
    mp_collect_aircraft(c, &fr, cam_pos, has_red, has_blue, &cnt);
    int drone_count = mp_collect_drones(c, &fr, cam_pos);
    if (c->stats.visible_aircraft == 0 && drone_count == 0) return;
    struct mp_gl_state saved;
    mp_gl_save(&saved);
    glEnable(GL_DEPTH_TEST);
    glDepthMask(GL_TRUE);
    glDisable(GL_BLEND);
    struct mp_draw_env env = {
        .view_proj = view_proj,
        .cam_pos = cam_pos,
        .sun_dir = sun_dir,
        .sun_color = sun_color,
        .t = t,
        .haze_scale = haze_scale,
    };
    if (c->stats.visible_aircraft > 0) {
        glUseProgram(g->inst_program);
        mp_set_common_uniforms(g->inst_program, &env);
        mp_draw_model_instanced(g, red_model, g_mp_scratch.red_batch,
                                cnt.red_near, cnt.red_mid, draw_calls_io, triangles_io);
        mp_draw_model_instanced(g, blue_model, g_mp_scratch.blue_batch,
                                cnt.blue_near, cnt.blue_mid, draw_calls_io, triangles_io);
        mp_draw_far_batch(g, cnt.far_count, draw_calls_io, triangles_io);
    }
    mp_draw_drone_batch(g, &env, drone_count, draw_calls_io, triangles_io);
    mp_gl_restore(&saved);
}

void rs_mp_gpu_draw_tracers(struct rs_mp_gpu *g, const struct rs_mp_client *c,
                            const float view_proj[16], uint64_t *draw_calls_io)
{
    if (!g || !g->initialized || !c || !view_proj) return;
    struct rs_vec3 cam_fwd = rs_v3(view_proj[3], view_proj[7], view_proj[11]);
    if (rs_v3_len(cam_fwd) > 1e-5f) cam_fwd = rs_v3_norm(cam_fwd);
    else cam_fwd = rs_v3(0.0f, 0.0f, 1.0f);
    int vert_count = 0;
    for (int i = 0; i < RS_MP_MAX_TRACERS; ++i) {
        const struct rs_mp_tracer *tr = &c->tracers[i];
        if (!tr->active || tr->life <= 0.0f) continue;
        mp_emit_tracer_quad(&g_mp_scratch.tracer_verts[vert_count], tr, cam_fwd);
        vert_count += MP_TRACER_VERTS_PER_ITEM;
    }
    if (vert_count == 0) return;
    struct mp_gl_state saved;
    mp_gl_save(&saved);
    glUseProgram(g->tracer_program);
    glUniformMatrix4fv(glGetUniformLocation(g->tracer_program, "uViewProj"),
                       1, GL_FALSE, view_proj);
    glEnable(GL_DEPTH_TEST);
    glDepthMask(GL_FALSE);
    glEnable(GL_BLEND);
    glBlendFunc(GL_SRC_ALPHA, GL_ONE);
    glDisable(GL_CULL_FACE);
    glBindBuffer(GL_ARRAY_BUFFER, g->tracer_vbo);
    glBufferSubData(GL_ARRAY_BUFFER, 0,
                    (GLsizeiptr)((size_t)vert_count * sizeof(struct mp_tracer_vert)),
                    g_mp_scratch.tracer_verts);
    glBindVertexArray(g->tracer_vao);
    glDrawArrays(GL_TRIANGLES, 0, (GLsizei)vert_count);
    if (draw_calls_io) *draw_calls_io += 1u;
    mp_gl_restore(&saved);
}
