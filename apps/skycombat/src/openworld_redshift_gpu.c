/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "sky_combat/openworld_redshift.h"
#include "sky_combat/openworld_redshift_font.h"
#include "sky_combat/openworld_redshift_hotasset.h"
#include "sky_combat/openworld_redshift_live.h"
#include "sky_combat/openworld_redshift_look.h"
#include "sky_combat/openworld_redshift_mp.h"
#include "sky_combat/openworld_redshift_rt_audio.h"
#include "sky_combat/openworld_redshift_studio.h"
#include "openworld_redshift_shaders.h"
#include "raylib.h"
#include "raymath.h"
#include "rlgl.h"
#include "external/glad.h"

#include <errno.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/stat.h>
#ifdef _WIN32
#include <direct.h>
#endif

enum { SHADOW_SIZE = 2048, DETAIL_VERTS = 4096, BENCHMARK_FRAMES = 300,
       MAX_FRAMES = RS_EXT_SECS * RS_RENDER_FPS, STRIDE = 8 };
enum { HERO, RIVAL, PROP, PILOT, MODEL_COUNT };
enum { SHADOW, PBR, SKY, WATER, VFX, BRIGHT, BLUR, COMPOSITE, PROGRAM_COUNT };
static const float near_plane = .10f, far_plane = 3000.f;
static const float prop_blur_threshold = .35f;

struct public_asset {
    const char *name, *sha3;
    int prims;
    unsigned triangles;
};
static const struct public_asset kit[] = {
    {"Redshift.glb", "0ed9f213e399e1718a4209451923d1e89f7003c8ab326731087ef2474b85a602", 14, 8944},
    {"Kestrel.glb", "d0119b35dc1a1c706cddfda56302ee37adbde507c18ab0d1ac1aa136bb10ecc4", 14, 8704},
    {"Propeller.glb", "834b65836b84e72e23f1e0ead28d33a456a481f3a9db5673059d8c8418e2321f", 2, 184}
};
struct target { GLuint fbo, color, depth; int w, h; };
struct stream { GLuint vao, vbo; int count, stride; };
struct effect_order { int index; float depth; };
enum { EFFECT_STRIDE = STRIDE + 6 };

struct renderer {
    GLuint programs[PROGRAM_COUNT], fullscreen, cockpit_atlas;
    struct target shadow[2], scene, bright, blur[2], output;
    struct rs_model_gpu models[MODEL_COUNT];
    struct rs_world_gpu world;
    struct stream scarf, instruments, control_surfaces, effects;
    struct rs_vfx_list vfx;
    struct effect_order order[RS_MAX_VFX];
    float effects_data[RS_MAX_VFX * 6 * EFFECT_STRIDE];
    float detail_data[DETAIL_VERTS * STRIDE];
    struct rs_perf_stats perf;
    struct rs_live_ctrl live;
    struct rs_look_ctrl look;
    struct rs_studio studio;
    struct rs_hotasset_ctrl hotasset;
    struct rs_mp_client *mp;
    struct rs_mp_gpu mp_gpu;
    struct rs_rt_audio rt_audio;
    bool live_bench_visible;
    bool gpu_profile;
    bool combined_audio_ok;
    GLuint live_gpu_q[2];
    GLuint pass_q[5];
    double pass_sum_ms[5];
    double pass_max_ms[5];
    int pass_samples;
    int live_gpu_idx;
    bool live_gpu_primed;
    double live_last_gpu_ms;
    bool prev_ring_cleared;
};
struct frame {
    struct rs_camera_state camera;
    struct rs_basis eye, aircraft[4], prop[4], pilot, city;
    bool visible[4];
    bool controlling_rival;
    float angle[4], rpm_norm[4];
    struct rs_vec3 sun, sunlight;
    Matrix vp, inverse_vp, light_vp[2];
    float t;
};

static bool join_path(char *out, size_t size, const char *dir, const char *name)
{
    int n = snprintf(out, size, "%s/%s", dir, name);
    return n >= 0 && (size_t)n < size;
}

static bool check_public_model(const struct public_asset *asset, const char *source,
                               struct rs_model_cpu *cpu)
{
    fprintf(stderr, "Redshift: %s from %s, %d primitives, %u triangles\n",
            asset->name, source, cpu->prim_count, (unsigned)cpu->total_triangles);
    if (cpu->prim_count == asset->prims && cpu->total_triangles == asset->triangles) return true;
    fprintf(stderr, "Redshift: %s expected %d primitives and %u triangles\n",
            asset->name, asset->prims, asset->triangles);
    rs_glb_free_cpu(cpu);
    return false;
}

static bool load_public(const struct public_asset *asset, const char *dir, struct rs_model_cpu *cpu)
{
    if (rs_cas_load_glb(getenv("Z23_ZCODE_DIR"), asset->sha3, cpu) &&
        check_public_model(asset, "Z23 CAS", cpu)) return true;
    if (rs_vault_load_glb_sha3("redshift-kit", asset->name, asset->sha3, cpu) &&
        check_public_model(asset, "Z23 asset vault", cpu)) return true;
    char path[4096];
    if (join_path(path, sizeof path, dir, asset->name) && rs_glb_load_cpu(path, cpu) &&
        check_public_model(asset, dir, cpu)) return true;
    fprintf(stderr, "Redshift: cannot load %s from Z23 CAS, the asset vault, or %s\n", asset->name, dir);
    return false;
}

static bool load_pilot(const struct rs_launch_opts *opts, struct rs_model_cpu *cpu)
{
    const char *path = opts->pilot_glb ? opts->pilot_glb : getenv("Z23_REDSHIFT_PILOT_GLB");
    bool loaded = path && *path && rs_glb_load_cpu(path, cpu);
    if (!loaded && path && *path)
        fprintf(stderr, "Redshift: private pilot GLB could not be loaded, using fallback\n");
    if (!loaded && !rs_build_fallback_pilot_cpu(cpu)) return false;
    fprintf(stderr, "Redshift: pilot (%s), %d primitives, %u triangles, %d textures, %d joints\n",
            loaded ? "local GLB" : "procedural", cpu->prim_count,
            (unsigned)cpu->total_triangles, cpu->tex_count, cpu->joint_count);
    return true;
}

static bool load_models(struct renderer *r, const struct rs_launch_opts *opts)
{
    const char *dir = opts->assets_dir ? opts->assets_dir : getenv("Z23_REDSHIFT_ASSETS_DIR");
    if (!dir || !*dir) dir = ".";
    for (int i = 0; i < MODEL_COUNT; ++i) {
        struct rs_model_cpu cpu = {0};
        bool loaded = i == PILOT ? load_pilot(opts, &cpu) : load_public(&kit[i], dir, &cpu);
        bool ok = loaded && rs_model_upload_gpu(&cpu, &r->models[i], i == PILOT);
        rs_glb_free_cpu(&cpu);
        if (!ok) return false;
    }
    return true;
}

struct shader_source { const GLchar *const *parts; GLsizei count; };
struct shader_pair { const char *name; struct shader_source vs, fs; };
#define SHADER(src) {src, sizeof(src) / sizeof((src)[0])}
static const struct shader_pair shader_sources[PROGRAM_COUNT] = {
    [SHADOW] = {"shadow", SHADER(k_rs_shadow_vs), SHADER(k_rs_shadow_fs)},
    [PBR] = {"PBR", SHADER(k_rs_pbr_vs), SHADER(k_rs_pbr_fs)},
    [SKY] = {"sky", SHADER(k_rs_sky_vs), SHADER(k_rs_sky_fs)},
    [WATER] = {"water", SHADER(k_rs_water_vs), SHADER(k_rs_water_fs)},
    [VFX] = {"VFX", SHADER(k_rs_vfx_vs), SHADER(k_rs_vfx_fs)},
    [BRIGHT] = {"bright pass", SHADER(k_rs_sky_vs), SHADER(k_rs_bright_fs)},
    [BLUR] = {"Gaussian blur", SHADER(k_rs_sky_vs), SHADER(k_rs_blur_fs)},
    [COMPOSITE] = {"composite", SHADER(k_rs_sky_vs), SHADER(k_rs_composite_fs)}
};
#undef SHADER

static GLuint compile_shader(const char *name, GLenum type, struct shader_source src)
{
    GLuint shader = glCreateShader(type);
    if (!shader) return 0;
    glShaderSource(shader, src.count, src.parts, NULL);
    glCompileShader(shader);
    GLint ok = GL_FALSE;
    glGetShaderiv(shader, GL_COMPILE_STATUS, &ok);
    if (ok) return shader;
    char log[2048] = {0};
    glGetShaderInfoLog(shader, sizeof log, NULL, log);
    fprintf(stderr, "Redshift: %s %s shader failed: %s\n", name,
            type == GL_VERTEX_SHADER ? "vertex" : "fragment", log);
    glDeleteShader(shader);
    return 0;
}

static GLuint link_program(const struct shader_pair *src)
{
    GLuint vs = compile_shader(src->name, GL_VERTEX_SHADER, src->vs);
    GLuint fs = compile_shader(src->name, GL_FRAGMENT_SHADER, src->fs);
    GLuint program = vs && fs ? glCreateProgram() : 0;
    GLint ok = GL_FALSE;
    if (program) {
        glAttachShader(program, vs);
        glAttachShader(program, fs);
        glLinkProgram(program);
        glGetProgramiv(program, GL_LINK_STATUS, &ok);
    }
    if (vs) glDeleteShader(vs);
    if (fs) glDeleteShader(fs);
    if (ok) return program;
    if (program) {
        char log[2048] = {0};
        glGetProgramInfoLog(program, sizeof log, NULL, log);
        fprintf(stderr, "Redshift: %s program failed to link: %s\n", src->name, log);
        glDeleteProgram(program);
    }
    return 0;
}

static GLuint target_texture(int w, int h, GLint format, GLenum pixels, GLenum type, GLint filter)
{
    GLuint texture = 0;
    glGenTextures(1, &texture);
    glBindTexture(GL_TEXTURE_2D, texture);
    glTexImage2D(GL_TEXTURE_2D, 0, format, w, h, 0, pixels, type, NULL);
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MIN_FILTER, filter);
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MAG_FILTER, filter);
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_WRAP_S, GL_CLAMP_TO_EDGE);
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_WRAP_T, GL_CLAMP_TO_EDGE);
    return texture;
}

static bool target_init(struct target *t, int w, int h, GLint color, bool depth)
{
    t->w = w;
    t->h = h;
    glGenFramebuffers(1, &t->fbo);
    glBindFramebuffer(GL_FRAMEBUFFER, t->fbo);
    if (color) {
        t->color = target_texture(w, h, color, GL_RGBA, GL_UNSIGNED_BYTE, GL_LINEAR);
        glFramebufferTexture2D(GL_FRAMEBUFFER, GL_COLOR_ATTACHMENT0, GL_TEXTURE_2D, t->color, 0);
    } else {
        glDrawBuffer(GL_NONE);
        glReadBuffer(GL_NONE);
    }
    if (depth) {
        t->depth = target_texture(w, h, GL_DEPTH_COMPONENT24, GL_DEPTH_COMPONENT, GL_UNSIGNED_INT, GL_NEAREST);
        glFramebufferTexture2D(GL_FRAMEBUFFER, GL_DEPTH_ATTACHMENT, GL_TEXTURE_2D, t->depth, 0);
    }
    GLenum status = glCheckFramebufferStatus(GL_FRAMEBUFFER);
    glBindFramebuffer(GL_FRAMEBUFFER, 0);
    if (t->fbo && status == GL_FRAMEBUFFER_COMPLETE) return true;
    fprintf(stderr, "Redshift: incomplete %dx%d framebuffer (0x%x)\n", w, h, (unsigned)status);
    return false;
}

static void target_bind(const struct target *t)
{
    glBindFramebuffer(GL_FRAMEBUFFER, t->fbo);
    glViewport(0, 0, t->w, t->h);
}

static void stream_attribute(GLuint index, GLint size, int stride, unsigned offset)
{
    glEnableVertexAttribArray(index);
    glVertexAttribPointer(index, size, GL_FLOAT, GL_FALSE, stride * sizeof(float),
                          (const void *)(uintptr_t)(offset * sizeof(float)));
}

static void stream_init(struct stream *s, int capacity, const float *data, int stride)
{
    glGenVertexArrays(1, &s->vao);
    glGenBuffers(1, &s->vbo);
    glBindVertexArray(s->vao);
    glBindBuffer(GL_ARRAY_BUFFER, s->vbo);
    glBufferData(GL_ARRAY_BUFFER, (GLsizeiptr)capacity * stride * sizeof(float),
                 data, data ? GL_STATIC_DRAW : GL_STREAM_DRAW);
    for (GLuint i = 0; i < 3; ++i)
        stream_attribute(i, i == 2 ? 2 : 3, stride, i * 3);
    if (stride == EFFECT_STRIDE) {
        stream_attribute(3, 4, stride, STRIDE);
        stream_attribute(4, 2, stride, STRIDE + 4);
    }
    glDisableVertexAttribArray(7);
    glBindVertexArray(0);
    glBindBuffer(GL_ARRAY_BUFFER, 0);
    s->count = data ? capacity : 0;
    s->stride = stride;
}

static void stream_update(struct stream *s, const float *vertices, int count)
{
    s->count = count;
    glBindBuffer(GL_ARRAY_BUFFER, s->vbo);
    glBufferSubData(GL_ARRAY_BUFFER, 0, (GLsizeiptr)count * s->stride * sizeof(float), vertices);
    glBindBuffer(GL_ARRAY_BUFFER, 0);
}

static void renderer_free(struct renderer *r)
{
    for (int i = 0; i < MODEL_COUNT; ++i) rs_model_free_gpu(&r->models[i]);
    rs_world_free_gpu(&r->world);
    const struct target *targets[] = {&r->shadow[0], &r->shadow[1], &r->scene, &r->bright,
                                       &r->blur[0], &r->blur[1], &r->output};
    for (size_t i = 0; i < sizeof targets / sizeof *targets; ++i) {
        glDeleteFramebuffers(1, &targets[i]->fbo);
        glDeleteTextures(1, &targets[i]->color);
        glDeleteTextures(1, &targets[i]->depth);
    }
    const struct stream *streams[] = {&r->scarf, &r->instruments, &r->control_surfaces, &r->effects};
    for (size_t i = 0; i < sizeof streams / sizeof *streams; ++i) {
        glDeleteVertexArrays(1, &streams[i]->vao);
        glDeleteBuffers(1, &streams[i]->vbo);
    }
    glDeleteVertexArrays(1, &r->fullscreen);
    glDeleteTextures(1, &r->cockpit_atlas);
    if (r->live_gpu_q[0] || r->live_gpu_q[1])
        glDeleteQueries(2, r->live_gpu_q);
    if (r->pass_q[0])
        glDeleteQueries(5, r->pass_q);
    rs_rt_audio_stop(&r->rt_audio);
    if (r->mp) {
        rs_mp_client_shutdown(r->mp);
        free(r->mp);
        r->mp = NULL;
    }
    rs_mp_gpu_free(&r->mp_gpu);
    rs_hotasset_free(&r->hotasset);
    rs_live_ctrl_shutdown(&r->live);
    rs_ui_font_free();
    for (int i = 0; i < PROGRAM_COUNT; ++i)
        if (r->programs[i]) glDeleteProgram(r->programs[i]);
}

static bool init_targets(struct renderer *r, int w, int h)
{
    return target_init(&r->shadow[0], SHADOW_SIZE, SHADOW_SIZE, 0, true) &&
           target_init(&r->shadow[1], SHADOW_SIZE, SHADOW_SIZE, 0, true) &&
           target_init(&r->scene, w, h, GL_RGBA16F, true) &&
           target_init(&r->bright, w / 2, h / 2, GL_RGBA16F, false) &&
           target_init(&r->blur[0], w / 2, h / 2, GL_RGBA16F, false) &&
           target_init(&r->blur[1], w / 2, h / 2, GL_RGBA16F, false) &&
           target_init(&r->output, w, h, GL_RGBA8, false);
}

static bool renderer_init(struct renderer *r, const struct rs_launch_opts *opts,
                          const struct rs_session *session)
{
    double start = GetTime();
    for (int i = 0; i < PROGRAM_COUNT; ++i) {
        r->programs[i] = link_program(&shader_sources[i]);
        if (!r->programs[i]) return false;
    }
    r->perf.shader_compile_ms = (GetTime() - start) * 1000;
    glGenVertexArrays(1, &r->fullscreen);
    stream_init(&r->scarf, DETAIL_VERTS, NULL, STRIDE);
    stream_init(&r->instruments, DETAIL_VERTS, NULL, STRIDE);
    stream_init(&r->control_surfaces, 256, NULL, STRIDE);
    stream_init(&r->effects, RS_MAX_VFX * 6, NULL, EFFECT_STRIDE);
    const uint8_t atlas[][4] = {
        {53,31,23,255}, {170,116,50,255}, {15,19,19,255}, {218,208,164,255}, {217,62,33,255}
    };
    r->cockpit_atlas = target_texture(1, 5, GL_SRGB8_ALPHA8, GL_RGBA, GL_UNSIGNED_BYTE, GL_NEAREST);
    glTexSubImage2D(GL_TEXTURE_2D, 0, 0, 0, 1, 5, GL_RGBA, GL_UNSIGNED_BYTE, atlas);
    if (!init_targets(r, opts->width, opts->height) || !load_models(r, opts)) return false;
    if (!rs_world_init_gpu(&r->world, session->viaduct)) return false;
    rs_world_load_vault_assets(&r->world);
    rs_ui_font_init();
    rs_hotasset_init(&r->hotasset, opts->live_assets_dir);
    (void)rs_look_init(&r->look, opts->live_look_glsl);
    rs_studio_init(&r->studio, opts->live_source,
                   r->look.source_path[0] ? r->look.source_path : opts->live_look_glsl,
                   opts->live_dir);
    r->mp = calloc(1, sizeof *r->mp);
    if (!r->mp || !rs_mp_gpu_init(&r->mp_gpu)) return false;
    r->live_bench_visible = opts->live_bench_visible;
    r->gpu_profile = opts->gpu_profile;
    glGenQueries(2, r->live_gpu_q);
    if (r->gpu_profile) glGenQueries(5, r->pass_q);
    return glGetError() == GL_NO_ERROR;
}

static void uniform_i(GLuint p, const char *name, int x) { glUniform1i(glGetUniformLocation(p, name), x); }
static void uniform_f(GLuint p, const char *name, float x) { glUniform1f(glGetUniformLocation(p, name), x); }
static void uniform_v(GLuint p, const char *name, struct rs_vec3 v)
{
    glUniform3f(glGetUniformLocation(p, name), v.x, v.y, v.z);
}
static void uniform_m(GLuint p, const char *name, Matrix m)
{
    float16 values = MatrixToFloatV(m);
    glUniformMatrix4fv(glGetUniformLocation(p, name), 1, GL_FALSE, values.v);
}

static void sampler(GLuint p, const char *name, int unit, GLuint tex)
{
    glActiveTexture(GL_TEXTURE0 + unit);
    glBindTexture(GL_TEXTURE_2D, tex);
    uniform_i(p, name, unit);
}

static Matrix basis_matrix(struct rs_basis b)
{
    return (Matrix){b.x.x,b.y.x,b.z.x,b.o.x, b.x.y,b.y.y,b.z.y,b.o.y,
                    b.x.z,b.y.z,b.z.z,b.o.z, 0,0,0,1};
}

static Vector3 vector(struct rs_vec3 v) { return (Vector3){v.x, v.y, v.z}; }

static struct rs_basis offset_basis(struct rs_basis b, float x, float y, float z)
{
    b.o = rs_basis_local(b, x, y, z);
    return b;
}

static struct rs_basis prop_spin(struct rs_basis b, float a)
{
    float c = cosf(a), s = sinf(a);
    struct rs_vec3 x = rs_v3_mad(rs_v3_mul(b.x, c), b.y, s);
    b.y = rs_v3_mad(rs_v3_mul(b.y, c), b.x, -s);
    b.x = x;
    return b;
}

static Matrix shadow_matrix(struct rs_vec3 center, struct rs_vec3 sun, float extent, float depth)
{
    struct rs_vec3 light = rs_v3_mad(center, sun, depth);
    Matrix view = MatrixLookAt(vector(light), vector(center), (Vector3){0,1,0});
    Matrix projection = MatrixOrtho(-extent, extent, -extent, extent, .1, depth * 2.0);
    return MatrixMultiply(view, projection);
}

static struct rs_basis city_basis(const struct rs_session *s, float t)
{
    float anchor_time = t < 3 ? 0 : s->duration_secs - 2.525f;
    struct rs_flight anchor = rs_sim_sample_path(s, anchor_time);
    struct rs_basis b = rs_basis_facing(anchor.pos, rs_v3(sinf(anchor.yaw), 0, cosf(anchor.yaw)), 0);
    return offset_basis(b, 0, -38, 0);
}

static void frame_aircraft(struct frame *f, const struct rs_session *s)
{
    f->aircraft[0] = rs_sim_flight_basis(s->pilot, true);
    f->pilot = offset_basis(f->aircraft[0], 0, .27f, -.328f);
    f->visible[0] = true;
    f->controlling_rival = s->controlling_rival;
    f->visible[1] = !f->camera.future_era &&
                    (s->manual || s->auto_ring_race || s->mission_mode ||
                     f->t < 31 || s->duration_secs == RS_EXT_SECS);
    f->aircraft[1] = rs_sim_rival_basis(s, f->t);
    static const float crossing[] = {8.93f, 30.53f};
    for (int i = 0; i < 2; ++i) {
        f->visible[i+2] = !f->camera.future_era && fabsf(f->t - crossing[i]) < 4;
        f->aircraft[i+2] = rs_sim_crossing_basis(s, f->t, crossing[i], i == 0 ? 1 : -1);
    }
    for (int i = 0; i < 4; ++i) {
        f->prop[i] = offset_basis(f->aircraft[i], 0, 0, 2.384f);
        f->angle[i] = s->prop_angle + i * 1.47f;
        f->rpm_norm[i] = 1;
    }
    f->rpm_norm[0] = s->gameplay_demo
        ? Clamp(rs_sim_engine_hz(s->pilot.speed, s->cmd_power) / 26, 0, 1)
        : Clamp((10 + 5.78f * s->cmd_power) / 15.78f, 0, 1);
}

static struct frame make_frame(const struct renderer *r, const struct rs_session *s)
{
    struct frame f = {.t = s->tick / (float)RS_SIM_HZ};
    if (r->mp && r->mp->enabled && r->mp->spec_mode == RS_MP_SPEC_AUTO_SHOWCASE)
        rs_mp_client_eval_showcase_cam(r->mp, s, &f.camera);
    else
        rs_director_eval_camera(s, 1, &f.camera);
    struct rs_camera_state c = f.camera;
    struct rs_vec3 forward = rs_v3_norm(rs_v3_sub(c.target, c.eye));
    f.eye = (struct rs_basis){c.eye, rs_v3_norm(rs_v3_cross(forward, c.up)), c.up, forward};
    Matrix view = MatrixLookAt(vector(c.eye), vector(c.target), vector(c.up));
    Matrix projection = MatrixPerspective(c.fov_deg * DEG2RAD, (double)r->output.w / r->output.h,
                                          near_plane, far_plane);
    f.vp = MatrixMultiply(view, projection);
    f.inverse_vp = MatrixInvert(f.vp);
    f.sun = rs_v3_norm(rs_v3(.63f, .29f, .81f));
    f.sunlight = c.future_era ? rs_v3(.91f, 1.18f, 1.81f) : rs_v3(4.0f, 3.20f, 2.30f);
    if (!c.future_era && s->live_rules_active && s->live_sun_warmth != 0.0f) {
        float w = s->live_sun_warmth;
        f.sunlight.x *= 1.0f + 0.35f * w;
        f.sunlight.y *= 1.0f + 0.05f * w;
        f.sunlight.z *= 1.0f - 0.32f * w;
    }
    // The near cascade spans 45 metres around the aircraft.
    f.light_vp[0] = shadow_matrix(s->pilot.pos, f.sun, 22.5f, 45);
    f.light_vp[1] = shadow_matrix(rs_v3_mad(s->pilot.pos, f.eye.z, 90), f.sun, 650, 650);
    f.city = city_basis(s, f.t);
    frame_aircraft(&f, s);
    return f;
}

static void lighting(GLuint p, const struct frame *f)
{
    uniform_m(p, "uViewProj", f->vp);
    uniform_v(p, "uCameraPos", f->eye.o);
    uniform_v(p, "uSunDir", f->sun);
    uniform_v(p, "uSunColor", f->sunlight);
    uniform_f(p, "uTime", f->t);
    uniform_f(p, "uFutureEra", f->camera.future_era);
}

static void count_draw(struct renderer *r, unsigned vertices)
{
    ++r->perf.total_draw_calls;
    r->perf.total_triangles += vertices / 3;
}

static void model_uniforms(GLuint p, const struct rs_model_gpu *m, const struct rs_prim_gpu *prim)
{
    const float *c = prim->base_color;
    glUniform4f(glGetUniformLocation(p, "uBaseColor"), c[0], c[1], c[2], c[3]);
    uniform_i(p, "uMatClass", prim->mat_class);
    uniform_f(p, "uMetallic", prim->metallic);
    uniform_f(p, "uRoughness", prim->roughness);
    uniform_i(p, "uBaseTexEncoded", 1);
    const int index[] = {prim->base_tex, prim->mr_tex, prim->norm_tex};
    const char *const flags[] = {"uHasBaseTex", "uHasMrTex", "uHasNormTex"};
    const char *const names[] = {"uBaseTex", "uMrTex", "uNormTex"};
    for (int i = 0; i < 3; ++i) {
        bool valid = index[i] >= 0 && index[i] < m->tex_count;
        uniform_i(p, flags[i], valid);
        sampler(p, names[i], i, valid ? m->textures[index[i]] : 0);
    }
}

static void apply_hero_hotasset_overrides(const struct renderer *r, GLuint p,
                                          const struct rs_prim_gpu *prim)
{
    if (r->hotasset.has_material_override && prim->mat_class == RS_MAT_PAINT) {
        glUniform4f(glGetUniformLocation(p, "uBaseColor"),
                    r->hotasset.mat_albedo[0], r->hotasset.mat_albedo[1],
                    r->hotasset.mat_albedo[2], 1.0f);
        uniform_f(p, "uMetallic", r->hotasset.mat_metallic);
        uniform_f(p, "uRoughness", r->hotasset.mat_roughness);
    }
    if (r->hotasset.override_tex != 0 &&
        (prim->mat_class == RS_MAT_PAINT || prim->mat_class == RS_MAT_CANVAS_WING)) {
        uniform_i(p, "uHasBaseTex", 1);
        sampler(p, "uBaseTex", 0, (GLuint)r->hotasset.override_tex);
    }
}

static void draw_model_ptr(struct renderer *r, GLuint p, const struct rs_model_gpu *m,
                           struct rs_basis basis, bool shaded, bool hero_overrides)
{
    if (!m || !m->uploaded) return;
    uniform_m(p, "uModel", basis_matrix(basis));
    uniform_i(p, "uInstanced", 0);
    for (int i = 0; i < m->prim_count; ++i) {
        const struct rs_prim_gpu *prim = &m->prims[i];
        if (shaded) {
            model_uniforms(p, m, prim);
            if (hero_overrides) apply_hero_hotasset_overrides(r, p, prim);
            glVertexAttrib4f(7, 1, 1, 1, 1);
        }
        glBindVertexArray(prim->vao);
        if (prim->indexed)
            glDrawElements(GL_TRIANGLES, (GLsizei)prim->draw_count, GL_UNSIGNED_INT, NULL);
        else
            glDrawArrays(GL_TRIANGLES, 0, (GLsizei)prim->draw_count);
        count_draw(r, prim->draw_count);
    }
}

static void draw_model(struct renderer *r, GLuint p, int id, struct rs_basis basis, bool shaded)
{
    draw_model_ptr(r, p, &r->models[id], basis, shaded, false);
}

static const struct rs_model_gpu *select_aircraft_model(const struct renderer *r,
                                                        const struct frame *f, int slot)
{
    bool swapped = (r->hotasset.use_rival_as_hero != f->controlling_rival);
    if (slot == 0) {
        if (r->hotasset.has_custom_hero_glb) return &r->hotasset.custom_hero_glb;
        return &r->models[swapped ? RIVAL : HERO];
    }
    if (slot == 1) return &r->models[swapped ? HERO : RIVAL];
    return &r->models[RIVAL];
}

static void draw_aircraft(struct renderer *r, GLuint p, const struct frame *f, bool shaded)
{
    for (int i = 0; i < 4; ++i) {
        if (!f->visible[i]) continue;
        const struct rs_model_gpu *m = select_aircraft_model(r, f, i);
        draw_model_ptr(r, p, m, f->aircraft[i], shaded, i == 0);
        if (f->rpm_norm[i] <= prop_blur_threshold)
            draw_model(r, p, PROP, prop_spin(f->prop[i], f->angle[i]), shaded);
    }
    if (!shaded || !f->camera.cockpit) draw_model(r, p, PILOT, f->pilot, shaded);
}

static int compare_effects(const void *left, const void *right)
{
    const struct effect_order *a = left, *b = right;
    if (a->depth > b->depth) return -1;
    if (a->depth < b->depth) return 1;
    return a->index - b->index;
}

static bool effect_is_beam(const struct rs_vfx_item *item)
{
    return item->kind == RS_VFX_TRACER || item->kind == RS_VFX_RIFT_ARC;
}

static void effect_quad(float *vertices, const struct rs_vfx_item *item, struct rs_basis eye)
{
    struct rs_vec3 x = rs_v3_mul(eye.x, item->radius);
    struct rs_vec3 y = rs_v3_mul(eye.y, item->radius);
    struct rs_vec3 a = rs_v3_sub(item->pos, x), b = rs_v3_add(item->pos, x);
    if (effect_is_beam(item)) {
        a = item->pos;
        b = item->pos2;
        struct rs_vec3 cross = rs_v3_cross(rs_v3_sub(b, a), rs_v3_sub(eye.o, rs_v3_mix(a, b, .5f)));
        if (rs_v3_len(cross) > .0001f) y = rs_v3_mul(rs_v3_norm(cross), item->radius);
    }
    const struct rs_vec3 corners[] = {rs_v3_sub(a,y), rs_v3_sub(b,y), rs_v3_add(b,y), rs_v3_add(a,y)};
    const unsigned indices[] = {0, 1, 2, 0, 2, 3};
    const float uv[][2] = {{0,0}, {1,0}, {1,1}, {0,1}};
    for (int i = 0; i < 6; ++i) {
        unsigned k = indices[i];
        const float vertex[EFFECT_STRIDE] = {
            corners[k].x, corners[k].y, corners[k].z, 0, 0, 0, uv[k][0], uv[k][1],
            item->color.x, item->color.y, item->color.z, item->alpha, item->kind, item->seed
        };
        memcpy(vertices + i * EFFECT_STRIDE, vertex, sizeof vertex);
    }
}

static void update_effects(struct renderer *r, const struct frame *f, const struct rs_session *s)
{
    rs_director_eval_vfx(s, f->t, &r->vfx);
    for (int i = 0; i < r->vfx.count; ++i) {
        const struct rs_vfx_item *item = &r->vfx.items[i];
        struct rs_vec3 center = effect_is_beam(item) ? rs_v3_mix(item->pos, item->pos2, .5f) : item->pos;
        r->order[i] = (struct effect_order){i, rs_v3_dot(rs_v3_sub(center, f->eye.o), f->eye.z)};
    }
    qsort(r->order, (size_t)r->vfx.count, sizeof r->order[0], compare_effects);
    for (int i = 0; i < r->vfx.count; ++i)
        effect_quad(r->effects_data + i * 6 * EFFECT_STRIDE, &r->vfx.items[r->order[i].index], f->eye);
    stream_update(&r->effects, r->effects_data, r->vfx.count * 6);
}

static float smooth_range(float x, float a, float b)
{
    float u = fmaxf(0, fminf(1, (x-a)/(b-a)));
    return u*u*(3-2*u);
}

static int append_flap_box(float *out, int count, int cap, struct rs_vec3 hinge,
                           struct rs_vec3 axis, struct rs_vec3 up, float angle,
                           float half_span, float chord, float thick)
{
    if (count + 36 > cap) return count;
    float c = cosf(angle), sn = sinf(angle);
    struct rs_vec3 back = rs_v3_cross(axis, up);
    struct rs_vec3 d_back = rs_v3_mad(rs_v3_mul(back, c), up, sn);
    struct rs_vec3 d_up = rs_v3_mad(rs_v3_mul(up, c), back, -sn);
    struct rs_vec3 p[8];
    for (int i = 0; i < 8; ++i) {
        float sx = (i & 1) ? half_span : -half_span;
        float sy = (i & 2) ? thick * 0.5f : -thick * 0.5f;
        float sz = (i & 4) ? -chord : 0.0f;
        p[i] = rs_v3_add(hinge, rs_v3_mad(rs_v3_mad(rs_v3_mul(axis, sx), d_up, sy), d_back, sz));
    }
    static const unsigned q[6][4] = {
        {0, 1, 5, 4}, {2, 6, 7, 3}, {0, 2, 3, 1},
        {4, 5, 7, 6}, {0, 4, 6, 2}, {1, 3, 7, 5}
    };
    static const int idx[6] = {0, 1, 2, 0, 2, 3};
    for (int f = 0; f < 6; ++f) {
        struct rs_vec3 n = rs_v3_norm(rs_v3_cross(rs_v3_sub(p[q[f][1]], p[q[f][0]]),
                                                  rs_v3_sub(p[q[f][2]], p[q[f][0]])));
        for (int k = 0; k < 6; ++k) {
            struct rs_vec3 v = p[q[f][idx[k]]];
            float row[STRIDE] = {v.x, v.y, v.z, n.x, n.y, n.z, 0.5f, 0.5f};
            memcpy(out + (size_t)count * STRIDE, row, sizeof row);
            ++count;
        }
    }
    return count;
}

static int build_control_surfaces(const struct rs_session *s, float *out, int cap)
{
    float roll = fmaxf(-1.0f, fminf(1.0f, s->cmd_roll));
    float pitch = fmaxf(-1.0f, fminf(1.0f, s->cmd_pitch));
    float yaw = fmaxf(-1.0f, fminf(1.0f, s->cmd_roll * 0.65f + s->pilot.rate * 0.25f));
    int n = 0;
    /* Flush trailing-edge ailerons on lower biplane wing (y=-0.315, z=-0.16) */
    n = append_flap_box(out, n, cap, rs_v3(-3.30f, -0.315f, -0.17f), rs_v3(1, 0, 0),
                        rs_v3(0, 1, 0), roll * 0.40f, 0.78f, 0.24f, 0.036f);
    n = append_flap_box(out, n, cap, rs_v3(3.30f, -0.315f, -0.17f), rs_v3(1, 0, 0),
                        rs_v3(0, 1, 0), -roll * 0.40f, 0.78f, 0.24f, 0.036f);
    /* Flush horizontal tailplane elevator (y=0.157, z=-4.24) */
    n = append_flap_box(out, n, cap, rs_v3(0.0f, 0.157f, -4.24f), rs_v3(1, 0, 0),
                        rs_v3(0, 1, 0), pitch * 0.36f, 1.12f, 0.26f, 0.036f);
    /* Flush vertical tailfin rudder (y=0.56, z=-4.58) */
    n = append_flap_box(out, n, cap, rs_v3(0.0f, 0.56f, -4.58f), rs_v3(0, 1, 0),
                        rs_v3(1, 0, 0), yaw * 0.34f, 0.44f, 0.28f, 0.036f);
    return n;
}

static void update_details(struct renderer *r, const struct frame *f, const struct rs_session *s)
{
    float t = f->t, speed = s->pilot.speed;
    float glance = smooth_range(t, 5, 5.8f) * (1-smooth_range(t, 7.0f, 7.6f)) -
                   smooth_range(t, 29, 29.9f) * (1-smooth_range(t, 31.2f, 32));
    if (s->manual) glance = 0;
    float stick_x = sinf(s->cmd_roll), stick_y = s->cmd_pitch;
    rs_pilot_update_skin_gpu(&r->models[PILOT], 1.32f * glance, .065f * sinf(t),
                             stick_x, stick_y, s->cmd_power);
    int count = rs_build_scarf_verts(t, speed, r->detail_data, DETAIL_VERTS);
    stream_update(&r->scarf, r->detail_data, count);
    count = build_control_surfaces(s, r->detail_data, 256);
    stream_update(&r->control_surfaces, r->detail_data, count);
    float rpm = 60 * (10 + 5.78f * s->cmd_power);
    count = rs_build_cockpit_verts(speed, s->pilot.pos.y, rpm, stick_x, stick_y, r->detail_data, DETAIL_VERTS);
    stream_update(&r->instruments, r->detail_data, count);
}

static void draw_stream(struct renderer *r, const struct stream *s)
{
    glBindVertexArray(s->vao);
    glDrawArrays(GL_TRIANGLES, 0, s->count);
    count_draw(r, (unsigned)s->count);
}

static void draw_details(struct renderer *r, GLuint p, const struct frame *f)
{
    uniform_i(p, "uHasBaseTex", 0);
    uniform_i(p, "uHasMrTex", 0);
    uniform_i(p, "uHasNormTex", 0);
    uniform_f(p, "uMetallic", .02f);
    uniform_f(p, "uRoughness", .86f);
    glVertexAttrib4f(7, 1, 1, 1, 1);
    uniform_i(p, "uMatClass", RS_MAT_CANVAS_WING);
    glUniform4f(glGetUniformLocation(p, "uBaseColor"), .93f, .88f, .76f, 1);
    uniform_m(p, "uModel", basis_matrix(f->aircraft[0]));
    if (!f->camera.cockpit) {
        draw_stream(r, &r->scarf);
        uniform_i(p, "uMatClass", RS_MAT_PAINT);
        uniform_f(p, "uMetallic", .18f);
        uniform_f(p, "uRoughness", .24f);
        glUniform4f(glGetUniformLocation(p, "uBaseColor"), .66f, .07f, .05f, 1);
        draw_stream(r, &r->control_surfaces);
    }
    if (f->camera.cockpit || f->camera.closeup) {
        uniform_i(p, "uMatClass", RS_MAT_LEATHER);
        uniform_i(p, "uHasBaseTex", 1);
        uniform_i(p, "uBaseTexEncoded", 0);
        sampler(p, "uBaseTex", 0, r->cockpit_atlas);
        glUniform4f(glGetUniformLocation(p, "uBaseColor"), 1, 1, 1, 1);
        draw_stream(r, &r->instruments);
    }
}

static void render_shadows(struct renderer *r, const struct frame *f, const struct rs_session *s)
{
    GLuint p = r->programs[SHADOW];
    glEnable(GL_DEPTH_TEST);
    glDepthMask(GL_TRUE);
    glUseProgram(p);
    for (int i = 0; i < 2; ++i) {
        target_bind(&r->shadow[i]);
        glClear(GL_DEPTH_BUFFER_BIT);
        uniform_m(p, "uLightVP", f->light_vp[i]);
        draw_aircraft(r, p, f, false);
        rs_world_draw_shadow_casters(&r->world, p, f->t, s->viaduct, f->camera.future_era, f->city,
                                     &r->perf.total_draw_calls, &r->perf.total_triangles);
    }
}

static void fullscreen(struct renderer *r)
{
    glBindVertexArray(r->fullscreen);
    glDrawArrays(GL_TRIANGLES, 0, 3);
    count_draw(r, 3);
}

static void draw_sky(struct renderer *r, const struct frame *f, const struct rs_session *s)
{
    glDisable(GL_DEPTH_TEST);
    glDepthMask(GL_FALSE);
    GLuint p = r->programs[SKY];
    glUseProgram(p);
    lighting(p, f);
    uniform_m(p, "uInvViewProj", f->inverse_vp);
    uniform_f(p, "uSunWarmth", s->live_rules_active ? s->live_sun_warmth : 0.0f);
    fullscreen(r);
    glDepthMask(GL_TRUE);
    glEnable(GL_DEPTH_TEST);
}

static void draw_world(struct renderer *r, const struct frame *f, const struct rs_session *s)
{
    uint64_t *draws = &r->perf.total_draw_calls, *tris = &r->perf.total_triangles;
    GLuint p = r->programs[PBR];
    glVertexAttrib4f(7, 1, 1, 1, 1);
    if (f->camera.future_era) {
        rs_world_draw_2087_city(&r->world, p, f->city, draws, tris);
        return;
    }
    rs_world_draw_terrain(&r->world, p, draws, tris);
    rs_world_draw_1940_props(&r->world, p, f->t, s->viaduct, draws, tris);
    GLuint water = r->programs[WATER];
    glUseProgram(water);
    lighting(water, f);
    uniform_f(water, "uSunWarmth", s->live_rules_active ? s->live_sun_warmth : 0.0f);
    uniform_v(water, "uViaductOrigin", s->viaduct.o);
    uniform_v(water, "uViaductForward", s->viaduct.z);
    rs_world_draw_river(&r->world, water, draws, tris);
}

static void draw_opaque(struct renderer *r, const struct frame *f, const struct rs_session *s)
{
    GLuint p = r->programs[PBR];
    glUseProgram(p);
    lighting(p, f);
    uniform_m(p, "uLightVP0", f->light_vp[0]);
    uniform_m(p, "uLightVP1", f->light_vp[1]);
    sampler(p, "uShadowMap0", 3, r->shadow[0].depth);
    sampler(p, "uShadowMap1", 4, r->shadow[1].depth);
    uniform_f(p, "uHazeScale", s->live_rules_active ? s->live_haze_scale : 1.0f);
    uniform_f(p, "uSunWarmth", s->live_rules_active ? s->live_sun_warmth : 0.0f);
    uniform_v(p, "uHeroPos", s->pilot.pos);
    uniform_v(p, "uPointLightPos", rs_basis_local(f->aircraft[0], 0, .85f, .84f));
    uniform_v(p, "uPointLightColor", f->camera.future_era ? rs_v3(.11f,.31f,.47f) : rs_v3(.15f,.069f,.024f));
    draw_world(r, f, s);
    glUseProgram(p);
    draw_aircraft(r, p, f, true);
    draw_details(r, p, f);
    if (r->mp && r->mp->enabled) {
        float16 vp_f = MatrixToFloatV(f->vp);
        rs_mp_gpu_draw_fleet(&r->mp_gpu, r->mp, &r->models[HERO], &r->models[RIVAL],
                             vp_f.v, f->eye.o, f->eye.z, f->sun, f->sunlight,
                             f->t, s->live_rules_active ? s->live_haze_scale : 1.0f,
                             &r->perf.total_draw_calls, &r->perf.total_triangles);
    }
}

static bool show_gameplay(const struct rs_session *s)
{
    return s->manual || s->ring_race || s->gameplay_demo;
}

static void draw_flight_props(struct renderer *r, const struct frame *f, const struct rs_session *s)
{
    GLuint p = r->programs[PBR];
    uint64_t *draws = &r->perf.total_draw_calls, *tris = &r->perf.total_triangles;
    if (!f->camera.future_era && show_gameplay(s))
        rs_world_draw_rings(&r->world, s, p, f->t, draws, tris);
    for (int i = 0; i < 4; ++i) {
        if (!f->visible[i] || f->rpm_norm[i] <= prop_blur_threshold) continue;
        struct rs_basis prop = offset_basis(f->prop[i], 0, 0, .015f);
        rs_world_draw_prop_blur(&r->world, p, prop, f->angle[i], f->rpm_norm[i], draws, tris);
    }
}

static void draw_transparent(struct renderer *r, const struct frame *f, const struct rs_session *s)
{
    glEnable(GL_BLEND);
    glDepthMask(GL_FALSE);
    draw_flight_props(r, f, s);
    GLuint p = r->programs[VFX];
    glUseProgram(p);
    lighting(p, f);
    glUniform2f(glGetUniformLocation(p, "uSunScreenDir"),
                rs_v3_dot(f->sun, f->eye.x), rs_v3_dot(f->sun, f->eye.y));
    if (r->effects.count) {
        /* Additive quads emit zero coverage with premultiplied RGB. */
        glBlendFunc(GL_ONE, GL_ONE_MINUS_SRC_ALPHA);
        draw_stream(r, &r->effects);
    }
    if (r->mp && r->mp->enabled) {
        float16 vp_f = MatrixToFloatV(f->vp);
        rs_mp_gpu_draw_tracers(&r->mp_gpu, r->mp, vp_f.v, &r->perf.total_draw_calls);
    }
    glDepthMask(GL_TRUE);
    glDisable(GL_BLEND);
}

static GLuint draw_bloom(struct renderer *r)
{
    GLuint p = r->programs[BRIGHT];
    target_bind(&r->bright);
    glUseProgram(p);
    sampler(p, "uSceneTex", 0, r->scene.color);
    fullscreen(r);

    p = r->programs[BLUR];
    glUseProgram(p);
    GLint direction = glGetUniformLocation(p, "uDirection");
    GLuint source = r->bright.color;
    for (int i = 0; i < 4; ++i) {
        int axis = i % 2;
        target_bind(&r->blur[axis]);
        sampler(p, "uSourceTex", 0, source);
        glUniform2f(direction, axis == 0, axis == 1);
        fullscreen(r);
        source = r->blur[axis].color;
    }
    return source;
}

static void draw_composite(struct renderer *r, const struct frame *f, const struct rs_session *s)
{
    glDisable(GL_DEPTH_TEST);
    glDisable(GL_FRAMEBUFFER_SRGB);
    GLuint bloom = draw_bloom(r);
    GLuint p = r->programs[COMPOSITE];
    target_bind(&r->output);
    glUseProgram(p);
    sampler(p, "uSceneTex", 0, r->scene.color);
    sampler(p, "uBloomTex", 1, bloom);
    sampler(p, "uDepthTex", 2, r->scene.depth);
    uniform_f(p, "uDofStrength", f->camera.dof_strength);
    uniform_f(p, "uDofFocus", f->camera.dof_focus_m);
    uniform_f(p, "uCloudMist", f->camera.cloud_mist);
    uniform_f(p, "uSpeedFactor", f->camera.speed_factor);
    uniform_f(p, "uTime", f->t);
    uniform_f(p, "uFutureEra", f->camera.future_era);
    uniform_f(p, "uNear", near_plane);
    uniform_f(p, "uFar", far_plane);
    uniform_f(p, "uFlash", (s->manual || s->auto_ring_race) ? 0 : rs_director_flash_intensity(f->t, s->duration_secs));
    uniform_f(p, "uBloomScale", s->live_rules_active ? s->live_bloom_scale : 1.0f);
    fullscreen(r);
}

enum {
    MENU_WATCH, MENU_PLAY, MENU_SKYWAR, MENU_CREATE, MENU_LEARN,
    MENU_AI_VS_AI, MENU_BRIDGE, MENU_COUNT
};
static const char *const menu_items[MENU_COUNT] = {
    [MENU_WATCH]    = "WATCH       CINEMATIC AUTO FLIGHT",
    [MENU_PLAY]     = "PLAY        VIADUCT PURSUIT (90s)",
    [MENU_SKYWAR]   = "SKY WAR 256 256-PLAYER OPEN WORLD",
    [MENU_CREATE]   = "CREATE      LIVE STUDIO + C23 / GLSL",
    [MENU_LEARN]    = "LEARN       4-STEP GUIDED CREATION",
    [MENU_AI_VS_AI] = "AI VS AI    SPECTATE PURSUIT DUEL",
    [MENU_BRIDGE]   = "BRIDGE      CENTRE ARCH CHALLENGE",
};

static Rectangle menu_row_rect(const struct target *out, int idx)
{
    float unit = out->h / 108.0f;
    float x = out->w * 0.055f;
    float y = out->h * 0.24f;
    float row = y + unit * (11.5f + 5.7f * (float)idx);
    return (Rectangle){x - unit * 1.4f, row - unit * 0.65f, unit * 48.0f, unit * 4.5f};
}

static void draw_title(const struct target *out, const struct rs_title_card *title)
{
    float x = out->w * .066f, y = out->h * .70f, unit = out->h / 108.0f;
    Color ivory = Fade((Color){248,245,236,255}, title->alpha);
    Color accent = Fade(title->ice_accent ? (Color){142,216,252,255} :
                        (Color){252,198,118,255}, title->alpha);
    if (title->hero_end) {
        float width = rs_ui_measure_text(title->headline, unit * 9.5f, true);
        x = (out->w - width) * 0.5f;
        y = out->h * .68f;
    }
    DrawRectangleRounded((Rectangle){x, y, unit * 5.2f, unit * 0.32f}, 0.5f, 4, accent);
    rs_ui_draw_text_shadow(title->eyebrow, x, y + unit * 1.1f, unit * 2.2f, accent, true);
    rs_ui_draw_text_shadow(title->headline, x, y + unit * 3.8f, unit * 9.5f, ivory, true);
}

static void draw_menu(const struct target *out, int selection)
{
    float unit = out->h / 108.0f;
    float x = out->w * 0.055f, y = out->h * 0.24f;
    Rectangle card = {x - unit * 3.2f, y - unit * 7.0f, unit * 52.0f, unit * 65.5f};
    DrawRectangleRounded(card, 0.04f, 8, (Color){7, 12, 22, 206});
    DrawRectangleRoundedLinesEx(card, 0.04f, 8, 1.5f, (Color){92, 232, 196, 110});
    rs_ui_draw_text_shadow("Z23 LIVE  /  ZERO-RESTART C23 + GLSL", x, y - unit * 3.8f,
                           unit * 2.0f, (Color){106, 228, 196, 255}, true);
    rs_ui_draw_text_shadow("REDSHIFT", x, y - unit * 0.4f, unit * 7.2f, RAYWHITE, true);
    for (int i = 0; i < MENU_COUNT; ++i) {
        bool sel = (i == selection);
        Color color = sel ? (Color){156, 224, 255, 255} : (Color){206, 214, 224, 255};
        Rectangle box = menu_row_rect(out, i);
        if (sel) {
            DrawRectangleRounded(box, 0.22f, 6, (Color){24, 48, 76, 195});
            DrawRectangleRounded((Rectangle){box.x, box.y + unit * 0.4f, unit * 0.45f, box.height - unit * 0.8f},
                                 0.5f, 4, (Color){92, 232, 196, 255});
        }
        rs_ui_draw_text_shadow(menu_items[i], x, box.y + unit * 0.65f, unit * 2.6f, color, sel);
    }
    rs_ui_draw_text_shadow("CLICK or UP/DOWN + ENTER    |    F2 Studio    F4 AI Edit    X Swap Plane    TAB Auto",
                           x, y + unit * 53.5f, unit * 1.55f, (Color){174, 186, 202, 255}, false);
}

static const char *ring_cleared_callout(const struct rs_session *s, Color *color,
                                        Color cleared)
{
    bool bullseye = s->ring_burst_strength > 1.5f;
    *color = bullseye ? (Color){255, 214, 72, 255} : cleared;
    const char *msg = s->ring_callout[0] ? s->ring_callout : "RING CLEARED!";
    int pts = s->last_ring_points > 0 ? s->last_ring_points : 250;
    return s->combo > 1
               ? TextFormat("%s +%d  (x%d)", msg, pts, s->combo)
               : TextFormat("%s +%d", msg, pts);
}

static const char *gameplay_objective(const struct rs_session *s, Color *color)
{
    const Color cleared = {166, 242, 182, 255};
    *color = RAYWHITE;
    if (s->failed) return "MISSION FAILED";
    if (s->completed && s->ring_race && !s->gameplay_demo) {
        if (s->rings_cleared < s->ring_count) return "RACE ENDED";
        *color = cleared;
        return "RACE COMPLETE";
    }
    if (s->ring_flash_timer > 0) return ring_cleared_callout(s, color, cleared);
    if (s->passed) {
        *color = cleared;
        return "ARCH CLEARED";
    }
    if (s->completed) return "MISSION COMPLETE";
    if ((s->ring_race || !s->bridge_challenge) && s->next_ring < s->ring_count) {
        float distance = rs_v3_len(rs_v3_sub(s->rings[s->next_ring].pos, s->pilot.pos));
        return TextFormat("RING %d/%d  %.0f M", s->next_ring + 1, s->ring_count, (double)distance);
    }
    return TextFormat("CENTRE ARCH  %.0f M", (double)fmaxf(0, rs_sim_arch_distance(s, s->pilot.pos)));
}

static void draw_hud_panel(int x, int y, int size, int width, const char *heading,
                           const char *detail, Color accent)
{
    Rectangle box = {(float)x, (float)y, (float)width, (float)size * 3.1f};
    DrawRectangleRounded(box, 0.20f, 8, (Color){10, 14, 22, 188});
    DrawRectangleRoundedLinesEx(box, 0.20f, 8, 1.2f, Fade(accent, 0.42f));
    DrawRectangleRounded((Rectangle){(float)x + 3.0f, (float)y + 6.0f, 3.5f, box.height - 12.0f},
                         0.5f, 4, accent);
    rs_ui_draw_text_shadow(heading, (float)x + size * 0.62f, (float)y + size * 0.34f,
                           (float)size * 1.08f, accent, true);
    rs_ui_draw_text_shadow(detail, (float)x + size * 0.62f, (float)y + size * 1.66f,
                           (float)size * 0.86f, (Color){236, 242, 248, 255}, false);
}

static int hud_panel_width(int size, const char *heading, const char *detail)
{
    float w1 = rs_ui_measure_text(heading, (float)size * 1.08f, true);
    float w2 = rs_ui_measure_text(detail, (float)size * 0.86f, false);
    return (int)ceilf((float)size * 1.25f + fmaxf(w1, w2));
}

static void draw_mission_finish_banner(const struct target *out, const struct rs_session *s)
{
    if (!s->mission_mode || !s->completed) return;
    float unit = out->h / 108.0f;
    float bw = unit * 54.0f, bh = unit * 24.0f;
    Rectangle box = {(out->w - bw) * 0.5f, (out->h - bh) * 0.44f, bw, bh};
    Color accent = s->mission_won ? (Color){106, 240, 176, 255} : (Color){255, 168, 88, 255};
    DrawRectangleRounded(box, 0.10f, 8, (Color){10, 14, 22, 222});
    DrawRectangleRoundedLinesEx(box, 0.10f, 8, 2.0f, accent);
    const char *title = s->mission_won ? "VIADUCT PURSUIT VICTORY!" : "PURSUIT TIME EXPIRED";
    rs_ui_draw_text_shadow(title, box.x + unit * 3.2f, box.y + unit * 3.0f, unit * 4.2f, accent, true);
    const char *summary = TextFormat("YOU %d  vs  RIVAL %d   |   RINGS %d   |   ARCH %d   |   LOCK %.1fs",
                                     s->score, s->mission_rival_score, s->rings_cleared,
                                     s->mission_arch_passes, (double)s->pursuit_lock_secs);
    rs_ui_draw_text_shadow(summary, box.x + unit * 3.2f, box.y + unit * 10.6f, unit * 2.2f, RAYWHITE, false);
    rs_ui_draw_text_shadow("[R] Instant Retry    |    [X] Swap Aircraft    |    [ESC] Main Menu",
                           box.x + unit * 3.2f, box.y + unit * 16.5f, unit * 2.0f,
                           (Color){176, 212, 236, 255}, false);
}

static void draw_gameplay_hud(const struct target *out, const struct rs_session *s)
{
    int size = (int)fmaxf(12, out->h / 40);
    Color accent;
    const char *heading = gameplay_objective(s, &accent);
    const char *telemetry = s->mission_mode
        ? TextFormat("%02d:%02d  YOU %d  RIVAL %d  LOCK %.1fs  ARCH %d  %.0f KM/H",
                     (int)(s->mission_time_left / 60.0f), (int)fmodf(s->mission_time_left, 60.0f),
                     s->score, s->mission_rival_score, (double)s->pursuit_lock_secs,
                     s->mission_arch_passes, (double)s->pilot.speed * 3.6)
        : TextFormat("%.0f KM/H  %.0f M  SCORE %d  BOOST %.0f%%%s%s",
                     (double)s->pilot.speed * 3.6, (double)s->pilot.pos.y, s->score,
                     (double)s->boost_charge * 100, s->easy_assist ? "  ASSIST" : "",
                     s->mouse_steer ? "  MOUSE" : "");
    draw_hud_panel(size, size, size, hud_panel_width(size, heading, telemetry), heading, telemetry, accent);

    const char *plane = s->controlling_rival ? "KESTREL" : "REDSHIFT";
    const char *view = s->mission_mode
        ? TextFormat("%s  %s", plane, s->auto_ring_race ? "[AI]" : "[MANUAL]")
        : (s->cam_mode == RS_CAM_COCKPIT ? "COCKPIT VIEW" :
           s->cam_mode == RS_CAM_FREE ? "FREE CAM" : "CHASE VIEW");
    float lead = s->rival_lead_m;
    if (!s->ring_race) {
        struct rs_vec3 rival = rs_sim_rival_pos(s, s->tick / (float)RS_SIM_HZ);
        lead = rs_v3_dot(rs_v3_sub(rival, s->pilot.pos), rs_sim_flight_basis(s->pilot, false).z);
    }
    const char *gap = s->mission_mode
        ? TextFormat("RIVAL %+.0f M  [X] SWAP  [F2] STUDIO", (double)lead)
        : TextFormat("RIVAL %+.0f M", (double)lead);
    int width = hud_panel_width(size, view, gap);
    draw_hud_panel(out->w - size - width, size, size, width, view, gap, RAYWHITE);
    draw_mission_finish_banner(out, s);
}

static void draw_overlay_layers(const struct renderer *r, const struct target *out,
                                const struct rs_session *s, const struct frame *f,
                                const struct rs_title_card *title,
                                bool menu, bool gameplay, bool live_hud, int selection)
{
    if (menu) {
        draw_menu(out, selection);
        return;
    }
    bool mp_on = r->mp && r->mp->enabled;
    if (mp_on) {
        float16 vp_f = MatrixToFloatV(f->vp);
        rs_mp_ui_draw(out->w, out->h, r->mp, s, vp_f.v, f->eye.o);
    } else if (gameplay) {
        draw_gameplay_hud(out, s);
    } else if (title->active) {
        draw_title(out, title);
    }
    if (live_hud) rs_live_draw_overlay(out->w, out->h, &r->live, s);
    rs_studio_draw(&r->studio, s, out->w, out->h);
}

static bool has_studio_overlay(const struct rs_studio *st)
{
    return st->open || st->learn_active || st->ai_toast_timer > 0.0f;
}

static void draw_overlay(const struct renderer *r, const struct target *out,
                         const struct rs_session *s, const struct frame *f,
                         bool interactive, int selection)
{
    struct rs_title_card title;
    rs_director_eval_title(s, f->t, &title);
    bool menu = interactive && s->menu_open;
    bool gameplay = show_gameplay(s);
    bool live_hud = r->live.enabled && r->live.overlay_visible;
    bool mp_on = r->mp && r->mp->enabled;
    if (!title.active && !gameplay && !menu && !live_hud && !mp_on &&
        !has_studio_overlay(&r->studio))
        return;
    Matrix projection = rlGetMatrixProjection(), model = rlGetMatrixModelview();
    rlSetMatrixProjection(MatrixOrtho(0, out->w, out->h, 0, -1, 1));
    rlSetMatrixModelview(MatrixIdentity());
    glUseProgram(0);
    glActiveTexture(GL_TEXTURE0);
    glEnable(GL_BLEND);
    glBlendFunc(GL_SRC_ALPHA, GL_ONE_MINUS_SRC_ALPHA);
    draw_overlay_layers(r, out, s, f, &title, menu, gameplay, live_hud, selection);
    rlDrawRenderBatchActive();
    rlSetMatrixProjection(projection);
    rlSetMatrixModelview(model);
    glDisable(GL_BLEND);
}

static double query_vram_used_mb(void)
{
    GLint total_kb = 0, avail_kb = 0;
    glGetIntegerv(0x9048, &total_kb); /* GL_GPU_MEMORY_INFO_TOTAL_AVAILABLE_MEMORY_NVX */
    glGetIntegerv(0x9049, &avail_kb); /* GL_GPU_MEMORY_INFO_CURRENT_AVAILABLE_VIDMEM_NVX */
    if (glGetError() != GL_NO_ERROR || total_kb <= 0 || avail_kb < 0 || avail_kb > total_kb)
        return -1.0;
    return (double)(total_kb - avail_kb) / 1024.0;
}

static void collect_pass_timings(struct renderer *r, double *pass_total_ms)
{
    double sum = 0.0;
    for (int k = 0; k < 5; ++k) {
        GLuint64 ns = 0;
        glGetQueryObjectui64v(r->pass_q[k], GL_QUERY_RESULT, &ns);
        double ms = (double)ns / 1000000.0;
        r->pass_sum_ms[k] += ms;
        if (ms > r->pass_max_ms[k]) r->pass_max_ms[k] = ms;
        sum += ms;
    }
    r->pass_samples++;
    if (pass_total_ms) *pass_total_ms = sum;
}

static void render_frame_passes(struct renderer *r, const struct frame *f,
                                const struct rs_session *s, bool interactive,
                                int selection, double *pass_total_ms)
{
    bool prof = r->gpu_profile && r->pass_q[0] != 0;
    if (prof) glBeginQuery(GL_TIME_ELAPSED, r->pass_q[0]);
    render_shadows(r, f, s);
    if (prof) glEndQuery(GL_TIME_ELAPSED);

    target_bind(&r->scene);
    glClear(GL_DEPTH_BUFFER_BIT);
    if (prof) glBeginQuery(GL_TIME_ELAPSED, r->pass_q[1]);
    draw_sky(r, f, s);
    if (prof) glEndQuery(GL_TIME_ELAPSED);

    if (prof) glBeginQuery(GL_TIME_ELAPSED, r->pass_q[2]);
    draw_opaque(r, f, s);
    if (prof) glEndQuery(GL_TIME_ELAPSED);

    if (prof) glBeginQuery(GL_TIME_ELAPSED, r->pass_q[3]);
    draw_transparent(r, f, s);
    if (prof) glEndQuery(GL_TIME_ELAPSED);

    if (prof) glBeginQuery(GL_TIME_ELAPSED, r->pass_q[4]);
    draw_composite(r, f, s);
    draw_overlay(r, &r->output, s, f, interactive, selection);
    if (prof) glEndQuery(GL_TIME_ELAPSED);

    if (prof) collect_pass_timings(r, pass_total_ms);
}

static void render_frame(struct renderer *r, const struct rs_session *s, bool interactive, int selection)
{
    struct frame f = make_frame(r, s);
    glDisable(GL_CULL_FACE);
    glDisable(GL_BLEND);
    glDepthFunc(GL_LEQUAL);
    update_details(r, &f, s);
    update_effects(r, &f, s);
    render_frame_passes(r, &f, s, interactive, selection, NULL);
    glBindVertexArray(0);
    glUseProgram(0);
    glBindFramebuffer(GL_FRAMEBUFFER, 0);
}

static bool save_image(const struct renderer *r, const char *path)
{
    if (rs_capture_save_png_fbo(r->output.fbo, r->output.w, r->output.h, path)) return true;
    fprintf(stderr, "Redshift: could not save PNG %s\n", path);
    return false;
}

static bool make_shots_dir(const char *path)
{
    if (!path) return true;
#ifdef _WIN32
    int result = _mkdir(path);
#else
    int result = mkdir(path, 0777);
#endif
    if (result == 0) return true;
    struct stat st;
    if (errno == EEXIST && stat(path, &st) == 0 && S_ISDIR(st.st_mode)) return true;
    fprintf(stderr, "Redshift: cannot create shots directory %s\n", path);
    return false;
}

static bool comparison_shot(const struct renderer *r, const char *dir, int frame, bool gameplay)
{
    struct preview { int frame; const char *name; };
    static const struct preview movie_shots[] = {
        {36,"0.6.png"}, {354,"5.9.png"}, {531,"8.85.png"}, {912,"15.2.png"},
        {993,"16.55.png"}, {1242,"20.7.png"}, {1692,"28.2.png"}, {2070,"34.5.png"}
    };
    static const struct preview gameplay_shots[] = {
        {120,"2.0.png"}, {348,"5.8.png"}, {510,"8.5.png"}, {750,"12.5.png"},
    };
    if (!dir) return true;
    const struct preview *shots = gameplay ? gameplay_shots : movie_shots;
    size_t count = gameplay ? sizeof gameplay_shots / sizeof *shots : sizeof movie_shots / sizeof *shots;
    for (size_t i = 0; i < count; ++i) {
        if (frame != shots[i].frame) continue;
        char path[4096];
        return join_path(path, sizeof path, dir, shots[i].name) && save_image(r, path);
    }
    return true;
}

struct measurement {
    GLuint queries[MAX_FRAMES];
    double cpu_ms[MAX_FRAMES], gpu_ms[MAX_FRAMES];
    int count, capacity;
};

static struct measurement *measurement_new(int capacity)
{
    if (capacity <= 0 || capacity > MAX_FRAMES) return NULL;
    struct measurement *m = calloc(1, sizeof *m);
    if (!m) return NULL;
    m->capacity = capacity;
    glGenQueries(capacity, m->queries);
    if (glGetError() == GL_NO_ERROR) return m;
    glDeleteQueries(capacity, m->queries);
    free(m);
    return NULL;
}

static void measurement_render(struct measurement *m, struct renderer *r, const struct rs_session *s)
{
    double start = GetTime();
    if (r->gpu_profile && r->pass_q[0]) {
        struct frame f = make_frame(r, s);
        double total_gpu = 0.0;
        glDisable(GL_CULL_FACE);
        glDisable(GL_BLEND);
        glDepthFunc(GL_LEQUAL);
        update_details(r, &f, s);
        update_effects(r, &f, s);
        render_frame_passes(r, &f, s, false, 0, &total_gpu);
        glBindVertexArray(0);
        glUseProgram(0);
        glBindFramebuffer(GL_FRAMEBUFFER, 0);
        m->gpu_ms[m->count] = total_gpu;
    } else {
        glBeginQuery(GL_TIME_ELAPSED, m->queries[m->count]);
        render_frame(r, s, false, 0);
        glEndQuery(GL_TIME_ELAPSED);
    }
    m->cpu_ms[m->count++] = (GetTime() - start) * 1000;
}

static bool measurement_report(struct measurement *m, struct renderer *r, const char *path)
{
    if (!(r->gpu_profile && r->pass_q[0])) {
        for (int i = 0; i < m->count; ++i) {
            GLuint64 elapsed = 0;
            glGetQueryObjectui64v(m->queries[i], GL_QUERY_RESULT, &elapsed);
            m->gpu_ms[i] = (double)elapsed / 1000000;
        }
    }
    r->perf.frames = m->count;
    rs_perf_probe_vram(&r->perf);
    rs_perf_finalize(&r->perf, m->cpu_ms, m->gpu_ms, m->count);
    bool ok = rs_perf_write_report(&r->perf, NULL);
    if (r->gpu_profile && r->pass_samples > 0) {
        static const char *const k_names[5] = {
            "shadow", "sky_clouds", "world_aircraft_water", "transparent_vfx", "bloom_composite"
        };
        fprintf(stderr, "Redshift GPU Pass Profile (avg / max over %d frames):\n", r->pass_samples);
        for (int k = 0; k < 5; ++k) {
            fprintf(stderr, "  %-22s avg=%6.3f ms  max=%6.3f ms\n",
                    k_names[k], r->pass_sum_ms[k] / r->pass_samples, r->pass_max_ms[k]);
        }
    }
    if (path && !rs_perf_write_report(&r->perf, path)) {
        fprintf(stderr, "Redshift: cannot write report %s\n", path);
        ok = false;
    }
    glDeleteQueries(m->capacity, m->queries);
    free(m);
    return ok;
}

static void step_to(struct rs_session *s, int tick)
{
    while (s->tick < tick) rs_sim_step_substep(s, 0, 0, 0);
}

static bool run_shot(struct renderer *r, struct rs_session *s, const struct rs_launch_opts *opts)
{
    step_to(s, (int)lroundf(opts->single_shot_sec * RS_SIM_HZ));
    render_frame(r, s, false, 0);
    const char *path = opts->single_shot_png ? opts->single_shot_png : "redshift-shot.png";
    return save_image(r, path);
}

static bool run_benchmark(struct renderer *r, struct rs_session *s, const struct rs_launch_opts *opts)
{
    struct measurement *m = measurement_new(BENCHMARK_FRAMES);
    if (!m) return false;
    for (int i = 0; i < BENCHMARK_FRAMES; ++i) {
        measurement_render(m, r, s);
        rs_sim_step_frame(s, 0, 0, 0);
    }
    return measurement_report(m, r, opts->report_path);
}

static bool begin_capture(struct rs_capture *c, const struct rs_launch_opts *opts,
                          const struct rs_session *s, const struct rs_audio_frame *flight,
                          int first, char wav[512])
{
    const char *mp4 = opts->out_mp4;
    if (!mp4) mp4 = opts->gameplay_demo ? "redshift-gameplay.mp4" : "redshift.mp4";
    int n = snprintf(wav, 512, "%s.redshift.wav", mp4);
    if (n < 0 || n >= 512) {
        fprintf(stderr, "Redshift: capture output path is too long\n");
        return false;
    }
#ifdef _WIN32
    FILE *reservation = fopen(wav, "wb");
#else
    FILE *reservation = fopen(wav, "wbx");
#endif
    if (!reservation) {
        fprintf(stderr, "Redshift: cannot reserve temporary audio %s\n", wav);
        return false;
    }
    bool ok = fclose(reservation) == 0;
    if (ok) ok = flight ? rs_audio_render_gameplay(s, wav, opts->duration_secs, flight) :
                          rs_audio_render_wav(s, wav, s->duration_secs);
    if (ok) ok = rs_capture_begin(c, mp4, wav, opts->width, opts->height, RS_RENDER_FPS, first);
    if (!ok) {
        fprintf(stderr, "Redshift: cannot render audio or start FFmpeg for %s\n", mp4);
        remove(wav);
    }
    return ok;
}

static void step_capture(struct rs_session *s)
{
    if (s->gameplay_demo) rs_sim_step_gameplay(s);
    else rs_sim_step_frame(s, 0, 0, 0);
}

static bool inside_centre_arch(const struct rs_session *s)
{
    struct rs_vec3 pos = s->pilot.pos;
    float lateral = rs_v3_dot(rs_v3_sub(pos, s->viaduct.o), s->viaduct.x);
    return fabsf(rs_sim_arch_distance(s, pos)) < 5.75f &&
           fabsf(lateral) < 15 && pos.y > 0 && pos.y < 25;
}

/* The encoder opens with its WAV input ready. Record the deterministic flight
 * once for audio, then repeat the same manual controls for video. */
static struct rs_audio_frame *record_gameplay(struct rs_session *s, int duration)
{
    int end = duration * RS_RENDER_FPS;
    struct rs_audio_frame *flight = calloc((size_t)end + 1, sizeof *flight);
    if (!flight) return NULL;
    rs_sim_start_gameplay(s, duration);
    for (int i = 0; i <= end; ++i) {
        rs_sim_gameplay_camera(s);
        flight[i] = (struct rs_audio_frame){
            .flight = s->pilot,
            .camera = s->cam_mode,
            .throttle = s->cmd_power,
            .prop_angle = s->prop_angle,
            .boost = s->boosting,
            .ring_passed = s->ring_just_cleared,
            .in_arch = inside_centre_arch(s),
        };
        if (i < end) rs_sim_step_gameplay(s);
    }
    if (s->failed || !s->completed || (duration >= 7 && !s->passed)) {
        fprintf(stderr, "Redshift: manual flight failed at %.3f s\n",
                (s->tick - RS_GAMEPLAY_START) / (double)RS_SIM_HZ);
        free(flight);
        return NULL;
    }
    rs_sim_start_gameplay(s, duration);
    return flight;
}

static bool capture_frames(struct measurement *m, struct renderer *r, struct rs_capture *c,
                           struct rs_session *s, const char *shots, int first, int end)
{
    for (int frame = 0; frame < first; ++frame) step_capture(s);
    for (int frame = first; frame < end; ++frame) {
        if (s->gameplay_demo) rs_sim_gameplay_camera(s);
        measurement_render(m, r, s);
        double overhead = 0;
        bool submitted = rs_capture_submit_fbo(c, r->output.fbo, &overhead);
        r->perf.capture_overhead_ms += overhead;
        if (!submitted || !comparison_shot(r, shots, frame, s->gameplay_demo)) {
            fprintf(stderr, "Redshift: capture failed at frame %d\n", frame);
            return false;
        }
        step_capture(s);
    }
    return true;
}

static bool run_capture(struct renderer *r, struct rs_session *s, const struct rs_launch_opts *opts)
{
    int first = opts->clip_start_frame < 0 ? 0 : opts->clip_start_frame;
    int end = opts->clip_end_frame < 0 ? opts->duration_secs * RS_RENDER_FPS : opts->clip_end_frame;
    if (!make_shots_dir(opts->shots_dir)) return false;
    struct rs_capture c = {0};
    char wav[512];
    struct rs_audio_frame *flight = NULL;
    if (opts->gameplay_demo) {
        flight = record_gameplay(s, opts->duration_secs);
        if (!flight) return false;
    }
    bool started = begin_capture(&c, opts, s, flight, first, wav);
    free(flight);
    if (!started) return false;

    struct measurement *m = measurement_new(end - first);
    bool frames_ok = m && capture_frames(m, r, &c, s, opts->shots_dir, first, end);
    bool encoder_ok = rs_capture_end(&c);
    if (remove(wav)) fprintf(stderr, "Redshift: could not remove temporary audio %s\n", wav);
    snprintf(r->perf.encoder, sizeof r->perf.encoder, "%s", c.encoder);
    r->perf.dropped_frames = end - first - c.frames_written;
    bool report_ok = m && measurement_report(m, r, opts->report_path);
    if (!encoder_ok) fprintf(stderr, "Redshift: FFmpeg did not finish the movie\n");
    return frames_ok && encoder_ok && report_ok;
}

static void present(const struct target *out)
{
    const int w = GetRenderWidth(), h = GetRenderHeight();
    GLint samples = 0;
    glGetIntegerv(GL_SAMPLES, &samples);
    glViewport(0, 0, w, h);
    if (!samples) {
        glBindFramebuffer(GL_READ_FRAMEBUFFER, out->fbo);
        glBlitFramebuffer(0, 0, out->w, out->h, 0, 0, w, h, GL_COLOR_BUFFER_BIT, GL_LINEAR);
        glBindFramebuffer(GL_READ_FRAMEBUFFER, 0);
        return;
    }
    Matrix projection = rlGetMatrixProjection(), model = rlGetMatrixModelview();
    rlSetMatrixProjection(MatrixOrtho(0, w, h, 0, -1, 1));
    rlSetMatrixModelview(MatrixIdentity());
    glActiveTexture(GL_TEXTURE0);
    DrawTexturePro((Texture2D){.id = out->color, .width = out->w, .height = out->h},
                   (Rectangle){0, 0, out->w, -out->h}, (Rectangle){0, 0, w, h},
                   (Vector2){0,0}, 0, WHITE);
    rlDrawRenderBatchActive();
    rlSetMatrixProjection(projection);
    rlSetMatrixModelview(model);
}

static float control_axis(float value)
{
    const float deadzone = .12f;
    return copysignf(fmaxf(0, fabsf(value) - deadzone) / (1 - deadzone), value);
}

static Vector2 mouse_controls(bool enabled, Vector2 previous)
{
    if (!enabled) return (Vector2){0};
    const Vector2 centre = {GetScreenWidth() * .5f, GetScreenHeight() * .5f};
    Vector2 mouse = GetMousePosition();
    Vector2 target = {
        control_axis(Clamp((mouse.x - centre.x) / centre.x, -1, 1)),
        control_axis(Clamp((mouse.y - centre.y) / centre.y, -1, 1)),
    };
    return Vector2Lerp(previous, target, 1 - expf(-12 * GetFrameTime()));
}

static float trigger_level(int axis)
{
    return Clamp((GetGamepadAxisMovement(0, axis) + 1) * .5f, 0, 1);
}

static void apply_gamepad(struct rs_control *control, bool *boost)
{
    control->roll += control_axis(GetGamepadAxisMovement(0, GAMEPAD_AXIS_LEFT_X));
    control->pitch += control_axis(GetGamepadAxisMovement(0, GAMEPAD_AXIS_LEFT_Y));
    float up = trigger_level(GAMEPAD_AXIS_RIGHT_TRIGGER);
    float down = trigger_level(GAMEPAD_AXIS_LEFT_TRIGGER);
    control->power += (1 - control->power) * up - control->power * down;
    *boost = *boost || up > .85f || IsGamepadButtonDown(0, GAMEPAD_BUTTON_RIGHT_FACE_DOWN);
}

static struct rs_control poll_controls(struct rs_session *s, bool gamepad, Vector2 *mouse)
{
    *mouse = mouse_controls(s->mouse_steer, *mouse);
    struct rs_control control = {
        .roll = (IsKeyDown(KEY_D) || IsKeyDown(KEY_RIGHT)) -
                (IsKeyDown(KEY_A) || IsKeyDown(KEY_LEFT)) + mouse->x,
        .pitch = (IsKeyDown(KEY_S) || IsKeyDown(KEY_DOWN)) -
                 (IsKeyDown(KEY_W) || IsKeyDown(KEY_UP)) + mouse->y,
        .power = .72f,
    };
    bool boost = IsKeyDown(KEY_LEFT_SHIFT) || IsKeyDown(KEY_RIGHT_SHIFT) || IsKeyDown(KEY_SPACE);
    if (gamepad) apply_gamepad(&control, &boost);
    if (boost) control.power = 1;
    rs_sim_set_boost(s, boost);
    return control;
}

static void start_challenge(struct rs_session *s, bool ring_race)
{
    bool assist = s->easy_assist, mouse = s->mouse_steer;
    if (ring_race) rs_sim_start_ring_race(s);
    else rs_sim_start_bridge_challenge(s);
    s->easy_assist = assist;
    s->mouse_steer = mouse;
}

static void live_ring_crossed_cb(struct rs_session *s, int ring_idx,
                                 float offset_m, float radius_m, void *ctx)
{
    struct renderer *r = (struct renderer *)ctx;
    rs_live_ctrl_eval_ring_crossing(&r->live, s, ring_idx, offset_m, radius_m);
    bool bullseye = radius_m > 0.001f && (offset_m / radius_m) < 0.35f;
    rs_rt_audio_trigger_ring(&r->rt_audio, s->combo, bullseye);
}

static void enable_live_creator(struct renderer *r, struct rs_session *s,
                                const struct rs_launch_opts *opts, bool open_studio)
{
    if (!r->live.enabled) {
        struct rs_launch_opts live_opts = *opts;
        live_opts.live_mode = true;
        (void)rs_live_ctrl_init(&r->live, &live_opts);
    }
    if (!r->look.enabled)
        (void)rs_look_init(&r->look, opts->live_look_glsl);
    if (r->live.enabled) {
        s->on_ring_crossed = live_ring_crossed_cb;
        s->on_ring_crossed_ctx = r;
    }
    if (!s->ring_race)
        rs_sim_start_auto_race(s);
    if (open_studio)
        rs_studio_open(&r->studio, true);
}

static void start_skywar_mp(struct renderer *r, struct rs_session *s,
                            const struct rs_launch_opts *opts, bool host_local)
{
    uint16_t port = opts->mp_port > 0 ? (uint16_t)opts->mp_port : (uint16_t)RS_MP_DEFAULT_PORT;
    const char *callsign = (opts->mp_callsign && opts->mp_callsign[0])
                               ? opts->mp_callsign : "WIN-NEON";
    rs_sim_start_auto_race(s);
    if (host_local) {
        struct rs_mp_server_cfg cfg = {
            .bind_host = "0.0.0.0",
            .port = port,
            .max_players = RS_MP_MAX_PLAYERS,
            .ai_bot_fill = opts->mp_bots > 0 ? opts->mp_bots : 255,
            .drones_per_player = opts->mp_drones > 0 ? opts->mp_drones : 4,
            .match_secs = RS_MP_MATCH_SECS,
            .converge_battle = true,
            .enable_live_sunset = true,
        };
        (void)rs_mp_client_host_local(r->mp, &cfg, callsign);
    } else {
        uint8_t team = (uint8_t)(opts->mp_team > 0 ? (opts->mp_team - 1) : 0);
        (void)rs_mp_client_init(r->mp, opts->mp_connect, port, callsign, team, true);
    }
}

static void menu_activate(int selection, struct renderer *r, struct rs_session *s,
                          const struct rs_launch_opts *opts)
{
    s->menu_open = false;
    switch (selection) {
    case MENU_WATCH:    rs_sim_start_auto_race(s); break;
    case MENU_PLAY:     rs_sim_start_mission(s, false); break;
    case MENU_SKYWAR:   start_skywar_mp(r, s, opts, true); break;
    case MENU_CREATE:   enable_live_creator(r, s, opts, true); break;
    case MENU_LEARN:
        enable_live_creator(r, s, opts, true);
        rs_studio_start_learn(&r->studio);
        break;
    case MENU_AI_VS_AI: rs_sim_start_mission(s, true); break;
    case MENU_BRIDGE:   start_challenge(s, false); break;
    }
}

static bool pressed(int key, bool gamepad, int button)
{
    return IsKeyPressed(key) || (gamepad && IsGamepadButtonPressed(0, button));
}

static void mp_shortcuts(struct renderer *r, const struct rs_session *s)
{
    if (!r->mp || !r->mp->enabled) return;
    static const int k_drone_keys[RS_DRONE_CMD_COUNT] = {
        KEY_ONE, KEY_TWO, KEY_THREE, KEY_FOUR, KEY_FIVE, KEY_SIX
    };
    for (int i = 0; i < RS_DRONE_CMD_COUNT; ++i) {
        if (IsKeyPressed(k_drone_keys[i]))
            rs_mp_client_issue_drone_cmd(r->mp, (enum rs_mp_drone_cmd)i, s->pilot.pos);
    }
    if (IsKeyPressed(KEY_F7)) {
        float next_warmth = r->mp->env.sun_warmth > 0.3f ? 0.0f : 0.85f;
        rs_mp_client_broadcast_env(r->mp, next_warmth, 1.15f, 1.1f, 1.35f);
    }
    if (IsKeyPressed(KEY_F8)) r->mp->scoreboard_open = !r->mp->scoreboard_open;
    if (IsKeyPressed(KEY_F9))
        r->mp->spec_mode = (enum rs_mp_spec_mode)((r->mp->spec_mode + 1) % 4);
}

static void studio_ai_shortcuts(struct renderer *r, struct rs_session *s,
                                const struct rs_launch_opts *opts)
{
    if (IsKeyPressed(KEY_F2)) {
        bool next = !r->studio.open;
        if (next && !r->live.enabled) enable_live_creator(r, s, opts, false);
        rs_studio_open(&r->studio, next);
    }
    if (IsKeyPressed(KEY_F4) && !r->live.enabled)
        enable_live_creator(r, s, opts, false);
    if (IsKeyPressed(KEY_F6) && rs_hotasset_cycle_builtin_aircraft(&r->hotasset))
        rs_rt_audio_trigger_reload(&r->rt_audio, true);
    if (IsKeyPressed(KEY_X) && (s->mission_mode || s->ring_race)) {
        rs_sim_swap_aircraft(s);
        rs_rt_audio_trigger_reload(&r->rt_audio, true);
    }
    mp_shortcuts(r, s);
}

static void live_shortcuts(struct renderer *r, struct rs_session *s,
                           const struct rs_launch_opts *opts)
{
    if (IsKeyPressed(KEY_TAB)) rs_sim_toggle_autopilot(s);
    if (IsKeyPressed(KEY_ENTER)) {
        if (s->auto_ring_race) rs_sim_toggle_autopilot(s);
        else rs_sim_take_control(s);
    }
    studio_ai_shortcuts(r, s, opts);
    if (IsKeyPressed(KEY_U) && r->live.enabled) (void)rs_live_ctrl_undo(&r->live);
    if (IsKeyPressed(KEY_F3) && r->live.enabled) r->live.overlay_visible = !r->live.overlay_visible;
}

static void flight_shortcuts(struct renderer *r, struct rs_session *s,
                             const struct rs_launch_opts *opts, bool gamepad)
{
    live_shortcuts(r, s, opts);
    if (pressed(KEY_C, gamepad, GAMEPAD_BUTTON_RIGHT_FACE_UP)) rs_sim_cycle_camera(s);
    if (IsKeyPressed(KEY_R)) {
        if (s->mission_mode) rs_sim_start_mission(s, s->mission_ai_vs_ai);
        else rs_sim_reset(s);
    }
    if (IsKeyPressed(KEY_B)) start_challenge(s, false);
    if (pressed(KEY_G, gamepad, GAMEPAD_BUTTON_RIGHT_FACE_RIGHT)) start_challenge(s, true);
    if (pressed(KEY_E, gamepad, GAMEPAD_BUTTON_RIGHT_FACE_LEFT)) rs_sim_toggle_easy_assist(s);
    if (IsKeyPressed(KEY_M)) {
        s->mouse_steer = !s->mouse_steer;
        if (s->mouse_steer) SetMousePosition(GetScreenWidth() / 2, GetScreenHeight() / 2);
    }
}

static void menu_mouse_input(const struct renderer *r, int *selection, bool *clicked)
{
    *clicked = false;
    int sw = GetScreenWidth(), sh = GetScreenHeight();
    if (sw <= 0 || sh <= 0) return;
    Vector2 mp = GetMousePosition();
    Vector2 scaled = {mp.x * (float)r->output.w / (float)sw,
                      mp.y * (float)r->output.h / (float)sh};
    for (int i = 0; i < MENU_COUNT; ++i) {
        if (CheckCollisionPointRec(scaled, menu_row_rect(&r->output, i))) {
            *selection = i;
            if (IsMouseButtonPressed(MOUSE_BUTTON_LEFT)) *clicked = true;
            return;
        }
    }
}

static void interactive_input(struct renderer *r, struct rs_session *s,
                              const struct rs_launch_opts *opts, int *selection, bool gamepad)
{
    if (pressed(KEY_ESCAPE, gamepad, GAMEPAD_BUTTON_MIDDLE_RIGHT)) {
        if (r->studio.open) rs_studio_open(&r->studio, false);
        else s->menu_open = !s->menu_open;
    }
    if (s->menu_open) {
        bool clicked = false;
        menu_mouse_input(r, selection, &clicked);
        if (pressed(KEY_UP, gamepad, GAMEPAD_BUTTON_LEFT_FACE_UP))
            *selection = (*selection + MENU_COUNT - 1) % MENU_COUNT;
        if (pressed(KEY_DOWN, gamepad, GAMEPAD_BUTTON_LEFT_FACE_DOWN))
            *selection = (*selection + 1) % MENU_COUNT;
        if (clicked || pressed(KEY_ENTER, gamepad, GAMEPAD_BUTTON_RIGHT_FACE_DOWN))
            menu_activate(*selection, r, s, opts);
        return;
    }
    flight_shortcuts(r, s, opts, gamepad);
}

static void render_interactive_timed(struct renderer *r, const struct rs_session *s,
                                     bool interactive, int selection)
{
    int cur = r->live_gpu_idx;
    int prev = 1 - cur;
    if (r->live_gpu_primed) {
        GLuint64 ns = 0;
        glGetQueryObjectui64v(r->live_gpu_q[prev], GL_QUERY_RESULT, &ns);
        r->live_last_gpu_ms = (double)ns / 1000000.0;
    }
    glBeginQuery(GL_TIME_ELAPSED, r->live_gpu_q[cur]);
    render_frame(r, s, interactive, selection);
    glEndQuery(GL_TIME_ELAPSED);
    r->live_gpu_idx = prev;
    r->live_gpu_primed = true;
}

static void apply_launch_mode(struct renderer *r, struct rs_session *s,
                              const struct rs_launch_opts *opts)
{
    if (opts->mp_connect && opts->mp_connect[0]) {
        start_skywar_mp(r, s, opts, false);
        s->menu_open = false;
    } else if (opts->mp_skywar_mode) {
        start_skywar_mp(r, s, opts, true);
        s->menu_open = false;
    } else if (opts->learn_mode) {
        enable_live_creator(r, s, opts, true);
        rs_studio_start_learn(&r->studio);
        s->menu_open = false;
    } else if (opts->live_mode) {
        enable_live_creator(r, s, opts, false);
        s->menu_open = false;
    } else if (opts->mission_mode || opts->play_mode) {
        rs_sim_start_mission(s, opts->mission_mode && opts->watch_mode);
        s->menu_open = false;
    } else if (opts->watch_mode) {
        rs_sim_start_auto_race(s);
        s->menu_open = false;
    } else {
        s->menu_open = !opts->demo_mode && !opts->hidden_window;
        if (s->menu_open) rs_sim_start_mission(s, true);
    }
    if (opts->ai_prompt && opts->ai_prompt[0])
        (void)rs_studio_apply_ai_prompt(&r->studio, opts->ai_prompt);
}

static void sync_live_look(struct renderer *r)
{
    if (!r->look.enabled) return;
    bool swapped = rs_look_poll_reload(&r->look, &r->programs[PBR], &r->programs[SKY]);
    r->live.metrics.look_generation = r->look.generation;
    r->live.metrics.look_compile_ms = r->look.compile_ms;
    r->live.metrics.look_error_active = r->look.error_active;
    r->live.metrics.look_error_line = r->look.error_line;
    snprintf(r->live.metrics.look_error_msg, sizeof(r->live.metrics.look_error_msg),
             "%.159s", r->look.error_msg);
    if (swapped) {
        r->studio.external_look_reloads++;
        rs_rt_audio_trigger_reload(&r->rt_audio, true);
    }
}

static void sync_interactive_audio(struct renderer *r, const struct rs_session *s)
{
    struct rs_camera_state cam = {0};
    rs_director_eval_camera(s, 1.0f, &cam);
    struct rs_vec3 right = rs_v3_norm(rs_v3_cross(rs_v3_sub(cam.target, cam.eye), cam.up));
    struct rs_rt_audio_snap snap;
    rs_rt_audio_snap_from_session(&snap, s, cam.eye, right, cam.cockpit);
    snap.muted = s->menu_open;
    rs_rt_audio_update(&r->rt_audio, &snap);
    if (!r->live.enabled && s->ring_just_cleared && !r->prev_ring_cleared)
        rs_rt_audio_trigger_ring(&r->rt_audio, s->combo, false);
    r->prev_ring_cleared = s->ring_just_cleared;
}

static void sync_live_systems(struct renderer *r, struct rs_session *s,
                              struct rs_control control, bool fire)
{
    if (r->live.enabled) {
        if (rs_live_ctrl_poll_frame(&r->live, s, NULL)) {
            r->studio.external_c23_reloads++;
            rs_rt_audio_trigger_reload(&r->rt_audio, true);
        }
        rs_live_ctrl_eval_frame(&r->live, s);
    }
    r->studio.c23_module_active = (r->live.enabled && r->live.metrics.active_generation > 0);
    if (!s->menu_open)
        rs_studio_update(&r->studio, s, r->output.w, r->output.h);
    rs_studio_apply_to_session(&r->studio, s);
    if (r->mp && r->mp->enabled) {
        rs_mp_client_update(r->mp, s, control.roll, control.pitch, control.power,
                            s->boost_cmd, fire, rs_mp_now_s());
    }
    sync_live_look(r);
    if (rs_hotasset_poll(&r->hotasset, &r->rt_audio))
        rs_rt_audio_trigger_reload(&r->rt_audio, true);
}

static void update_interactive_cursor(const struct renderer *r, const struct rs_session *s)
{
    if (s->menu_open || r->studio.open || r->live.enabled) ShowCursor();
    else HideCursor();
}

static bool step_interactive_sim(struct rs_session *s, const struct rs_launch_opts *opts,
                                 struct rs_control control)
{
    if (!s->manual && !s->auto_ring_race && !s->mission_mode &&
        s->tick >= opts->duration_secs * RS_SIM_HZ)
        s->completed = true;
    if (opts->hidden_window && s->completed) return false;
    if (s->menu_open) {
        rs_sim_step_frame(s, 0.0f, 0.0f, 0.72f);
        return true;
    }
    rs_sim_step_frame(s, control.roll, control.pitch, control.power);
    return true;
}

static void run_interactive(struct renderer *r, struct rs_session *s, const struct rs_launch_opts *opts)
{
    int selection = 0;
    Vector2 mouse = {0};
    apply_launch_mode(r, s, opts);
    if (!opts->hidden_window && !opts->no_audio)
        (void)rs_rt_audio_start(&r->rt_audio);
    SetExitKey(KEY_NULL);
    SetTargetFPS(RS_RENDER_FPS);
    while (!WindowShouldClose()) {
        update_interactive_cursor(r, s);
        bool gamepad = IsGamepadAvailable(0);
        interactive_input(r, s, opts, &selection, gamepad);
        struct rs_control control = s->menu_open ? (struct rs_control){.power = 0.72f}
                                                 : poll_controls(s, gamepad, &mouse);
        bool fire = !s->menu_open && !r->studio.open &&
                    (IsKeyDown(KEY_F) || IsMouseButtonDown(MOUSE_BUTTON_LEFT));
        sync_live_systems(r, s, control, fire);
        sync_interactive_audio(r, s);
        BeginDrawing();
        render_interactive_timed(r, s, !opts->hidden_window, selection);
        if (!opts->hidden_window) present(&r->output);
        EndDrawing();
        if (r->live.enabled)
            rs_live_ctrl_mark_presented(&r->live, s, r->live_last_gpu_ms, (double)GetFPS());
        if (!step_interactive_sim(s, opts, control)) break;
    }
    rs_rt_audio_stop(&r->rt_audio);
}

static void live_bench_render_cb(void *ctx, const struct rs_session *s,
                                 struct rs_bench_frame_timing *timing)
{
    struct renderer *r = (struct renderer *)ctx;
    double t0 = GetTime();
    if (r->live_bench_visible) BeginDrawing();
    glBeginQuery(GL_TIME_ELAPSED, r->live_gpu_q[0]);
    render_frame(r, s, r->live_bench_visible, 0);
    if (r->live_bench_visible) present(&r->output);
    glEndQuery(GL_TIME_ELAPSED);
    double t_sub = GetTime();
    GLuint64 ns = 0;
    glGetQueryObjectui64v(r->live_gpu_q[0], GL_QUERY_RESULT, &ns);
    double t_gpu = GetTime();
    if (r->live_bench_visible) EndDrawing();
    double t_pres = GetTime();
    r->live_last_gpu_ms = (double)ns / 1000000.0;
    if (timing) {
        timing->submit_ms = (t_sub - t0) * 1000.0;
        timing->gpu_complete_ms = r->live_last_gpu_ms;
        timing->present_ms = r->live_bench_visible ? (t_pres - t_gpu) * 1000.0 : 0.0;
        timing->total_frame_ms = (t_pres - t0) * 1000.0;
        timing->vram_used_mb = query_vram_used_mb();
        timing->visible_window = r->live_bench_visible;
    }
}

static void combined_render_cb(void *ctx, struct rs_session *s,
                               struct rs_bench_frame_timing *timing)
{
    struct renderer *r = (struct renderer *)ctx;
    sync_interactive_audio(r, s);
    live_bench_render_cb(ctx, s, timing);
}

static bool combined_poll_look_cb(void *ctx, uint64_t *look_gen_out, bool *look_err_out)
{
    struct renderer *r = (struct renderer *)ctx;
    bool swapped = rs_look_poll_reload(&r->look, &r->programs[PBR], &r->programs[SKY]);
    if (swapped) rs_rt_audio_trigger_reload(&r->rt_audio, true);
    if (look_gen_out) *look_gen_out = r->look.generation;
    if (look_err_out) *look_err_out = r->look.error_active;
    return swapped;
}

static bool combined_swap_glb_cb(void *ctx, bool use_rival_mesh,
                                 char *active_name_out, size_t cap)
{
    struct renderer *r = (struct renderer *)ctx;
    r->hotasset.use_rival_as_hero = use_rival_mesh;
    r->hotasset.asset_gen++;
    snprintf(r->hotasset.active_aircraft_name, sizeof(r->hotasset.active_aircraft_name),
             "%s", use_rival_mesh ? "Kestrel.glb" : "Redshift.glb");
    if (active_name_out && cap > 0)
        snprintf(active_name_out, cap, "%s", r->hotasset.active_aircraft_name);
    rs_rt_audio_trigger_reload(&r->rt_audio, true);
    return true;
}

static bool combined_audio_healthy_cb(void *ctx, uint64_t *frames_rendered_out)
{
    struct renderer *r = (struct renderer *)ctx;
    uint64_t rendered = rs_rt_audio_frames_rendered(&r->rt_audio);
    if (frames_rendered_out) *frames_rendered_out = rendered;
    return r->combined_audio_ok && rendered > 0;
}

static int run_combined_test(struct renderer *r, struct rs_session *s,
                             const struct rs_launch_opts *opts)
{
    r->live_bench_visible = !opts->hidden_window;
    r->combined_audio_ok = !opts->no_audio && rs_rt_audio_start(&r->rt_audio);
    struct rs_combined_hooks hooks = {
        .render_frame_cb = combined_render_cb,
        .poll_look_cb = combined_poll_look_cb,
        .swap_glb_cb = combined_swap_glb_cb,
        .audio_healthy_cb = combined_audio_healthy_cb,
        .look_glsl_path = r->look.source_path,
    };
    bool ok = rs_live_run_combined_stress(s, opts, &hooks, r);
    rs_rt_audio_stop(&r->rt_audio);
    return ok ? 0 : 1;
}

static bool capture_skywar_frames(struct renderer *r, struct rs_session *s,
                                  struct rs_capture *c, struct measurement *m,
                                  const char *shots_dir, int total_frames)
{
    double sim_t = rs_mp_now_s();
    for (int f = 0; f < total_frames; ++f) {
        r->mp->showcase_time_s = (float)f / (float)RS_RENDER_FPS;
        if (f == 76 * RS_RENDER_FPS)
            rs_mp_client_broadcast_env(r->mp, 0.88f, 1.18f, 1.15f, 1.40f);
        if (f == 84 * RS_RENDER_FPS) r->mp->scoreboard_open = true;
        sim_t += 1.0 / (double)RS_RENDER_FPS;
        rs_mp_client_update(r->mp, s, 0.0f, 0.0f, 0.85f, false, (f % 18) < 4, sim_t);
        measurement_render(m, r, s);
        double overhead = 0;
        if (!rs_capture_submit_fbo(c, r->output.fbo, &overhead)) return false;
        r->perf.capture_overhead_ms += overhead;
        if (shots_dir && (f % (10 * RS_RENDER_FPS)) == 30) {
            char spath[512];
            snprintf(spath, sizeof spath, "%s/skywar_%02ds.png", shots_dir, f / RS_RENDER_FPS);
            (void)save_image(r, spath);
        }
        rs_sim_step_frame(s, 0.0f, 0.0f, 0.85f);
    }
    return true;
}

static bool run_skywar_showcase_capture(struct renderer *r, struct rs_session *s,
                                        const struct rs_launch_opts *opts)
{
    int duration = opts->duration_secs > 0 ? opts->duration_secs : RS_EXT_SECS;
    if (duration > RS_EXT_SECS) duration = RS_EXT_SECS;
    int total_frames = duration * RS_RENDER_FPS;
    struct rs_launch_opts cap_opts = *opts;
    cap_opts.capture_mode = true;
    cap_opts.duration_secs = duration;
    if (!cap_opts.out_mp4) cap_opts.out_mp4 = "z23-skywar-256-showcase.mp4";
    if (!make_shots_dir(cap_opts.shots_dir)) return false;

    start_skywar_mp(r, s, &cap_opts, !(opts->mp_connect && opts->mp_connect[0]));
    r->mp->spec_mode = RS_MP_SPEC_AUTO_SHOWCASE;
    struct rs_capture c = {0};
    char wav[512];
    if (!begin_capture(&c, &cap_opts, s, NULL, 0, wav)) return false;

    struct measurement *m = measurement_new(total_frames);
    bool frames_ok = m && capture_skywar_frames(r, s, &c, m, cap_opts.shots_dir, total_frames);
    bool encoder_ok = rs_capture_end(&c);
    (void)remove(wav);
    snprintf(r->perf.encoder, sizeof r->perf.encoder, "%s", c.encoder);
    r->perf.dropped_frames = total_frames - c.frames_written;
    bool report_ok = m && measurement_report(m, r, cap_opts.report_path);
    return frames_ok && encoder_ok && report_ok;
}

static int run_mode(struct renderer *r, struct rs_session *s, const struct rs_launch_opts *opts)
{
    if (opts->combined_test_mode) return run_combined_test(r, s, opts);
    if (opts->mp_showcase_movie) return run_skywar_showcase_capture(r, s, opts) ? 0 : 1;
    if (opts->live_bench_mode)
        return rs_live_run_benchmark_suite(s, opts, live_bench_render_cb, r) ? 0 : 1;
    if (opts->single_shot_sec >= 0) return run_shot(r, s, opts) ? 0 : 1;
    if (opts->capture_mode) return run_capture(r, s, opts) ? 0 : 1;
    if (opts->benchmark_mode) return run_benchmark(r, s, opts) ? 0 : 1;
    run_interactive(r, s, opts);
    return 0;
}

static int run_renderer(struct renderer *r, struct rs_session *s,
                        const struct rs_launch_opts *opts)
{
    memset(r, 0, sizeof *r);
    if (!glGetQueryObjectui64v) {
        fputs("Redshift: OpenGL 3.3 Core is required\n", stderr);
        return 1;
    }
    if (opts->capture_mode || opts->benchmark_mode || opts->mp_showcase_movie)
        rs_perf_probe_gpu(&r->perf, opts->width, opts->height);
    if (opts->benchmark_mode && r->perf.is_software) {
        fprintf(stderr, "Redshift: benchmark requires hardware OpenGL, found %s\n", r->perf.adapter);
        rs_perf_write_report(&r->perf, NULL);
        if (opts->report_path) rs_perf_write_report(&r->perf, opts->report_path);
        return 4;
    }
    if (!renderer_init(r, opts, s)) {
        fputs("Redshift: GPU initialization failed\n", stderr);
        return 1;
    }
    return run_mode(r, s, opts);
}

static int run_window(struct rs_session *s, struct rs_launch_opts opts)
{
    bool offscreen = opts.hidden_window || opts.capture_mode || opts.benchmark_mode ||
                     opts.mp_showcase_movie ||
                     (opts.live_bench_mode && !opts.live_bench_visible) ||
                     opts.single_shot_sec >= 0;
    if (opts.benchmark_mode || opts.live_bench_mode || opts.combined_test_mode ||
        opts.mp_showcase_movie) {
        opts.width = 1920;
        opts.height = 1080;
    }
    SetConfigFlags(offscreen ? FLAG_WINDOW_HIDDEN | FLAG_MSAA_4X_HINT : FLAG_MSAA_4X_HINT);
    InitWindow(opts.width, opts.height, "Z23 Live - Project Redshift");
    if (!IsWindowReady()) return 1;
    struct renderer *r = calloc(1, sizeof *r);
    int status = 1;
    if (!r) {
        fputs("Redshift: allocation failed\n", stderr);
    } else {
        status = run_renderer(r, s, &opts);
        renderer_free(r);
    }
    free(r);
    CloseWindow();
    return status;
}

static int run_mp_headless(const struct rs_launch_opts *opts)
{
    uint16_t port = opts->mp_port > 0 ? (uint16_t)opts->mp_port : (uint16_t)RS_MP_DEFAULT_PORT;
    if (opts->mp_host_mode) {
        struct rs_mp_server_cfg cfg = {
            .bind_host = "0.0.0.0",
            .port = port,
            .max_players = RS_MP_MAX_PLAYERS,
            .ai_bot_fill = opts->mp_bots,
            .drones_per_player = opts->mp_drones > 0 ? opts->mp_drones : 4,
            .match_secs = opts->duration_secs > 0 ? opts->duration_secs : RS_MP_MATCH_SECS,
            .converge_battle = opts->mp_converge,
            .enable_live_sunset = true,
        };
        return rs_mp_server_run_standalone(&cfg, (double)opts->duration_secs, opts->report_path);
    }
    struct rs_mp_swarm_cfg scfg = {
        .server_host = (opts->mp_connect && opts->mp_connect[0]) ? opts->mp_connect : "127.0.0.1",
        .server_port = port,
        .client_count = opts->mp_swarm_clients,
        .duration_s = opts->duration_secs > 0 ? (double)opts->duration_secs : 10.0,
        .converge_battle = opts->mp_converge,
        .test_reconnect = opts->mp_reconnect_test,
        .report_json_path = opts->report_path,
    };
    struct rs_mp_swarm_report rep = {0};
    return rs_mp_run_headless_swarm(&scfg, &rep) ? 0 : 1;
}

int rs_run_app(const struct rs_launch_opts *opts)
{
    if (!opts) return 2;
    if (opts->mp_host_mode || opts->mp_swarm_clients > 0)
        return run_mp_headless(opts);
    struct rs_session *s = malloc(sizeof *s);
    if (!s) {
        fputs("Redshift: allocation failed\n", stderr);
        return 1;
    }
    rs_sim_init(s, opts->duration_secs > RS_STD_SECS ? RS_EXT_SECS : RS_STD_SECS);
    int status = run_window(s, *opts);
    free(s);
    return status;
}
