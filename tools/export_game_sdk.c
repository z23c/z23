/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0.
 *
 * purpose: export a standalone, self-contained C23 game SDK directory (and
 * optional deterministic POSIX ustar .tar archive) containing the 20 curated
 * Apache-2.0 game packages, minimal vendored raylib/RGFW/X11 windowing
 * closure, runnable examples, standalone Makefile, README, licenses, and
 * manifest.json with zero core/engine/node/wallet dependencies.
 */

#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

#ifdef _WIN32
#include <direct.h>
#endif

enum {
    SDK_PATH_CAP = 1024,
    SDK_REL_CAP = 256,
    SDK_MAX_FILES = 1024,
    SDK_DIR_NAMES_MAX = 128,
    SDK_NAME_CAP = 128,
    SDK_IO_BUF_SIZE = 65536
};

struct sdk_file_list {
    char paths[SDK_MAX_FILES][SDK_REL_CAP];
    size_t count;
};

struct sdk_dir_names {
    char names[SDK_DIR_NAMES_MAX][SDK_NAME_CAP];
    size_t count;
};

struct sdk_cfg {
    const char *repo_dir;
    const char *out_dir;
    const char *tar_path;
    const char *commit_override;
    bool force;
};

static unsigned char g_io_buf[SDK_IO_BUF_SIZE];
static struct sdk_file_list g_emitted;

static const char *const k_packages[] = {
    "zmath",      "zphysics", "zcollision", "zcloth",   "zobjmesh",
    "zmesh",      "zrender",  "zmaterial",  "zanim",    "zcharacter",
    "zaudio",     "zterrain", "zweather",   "zinput",   "zcamera",
    "zhud",       "zsession", "zreplicate", "zreplay",  "zplaytest",
};

static const size_t k_package_count =
    sizeof(k_packages) / sizeof(k_packages[0]);

static const char *const k_raylib_files[] = {
    "vendor/raylib/LICENSE",
    "vendor/raylib/src/rcore.c",
    "vendor/raylib/src/rshapes.c",
    "vendor/raylib/src/rtext.c",
    "vendor/raylib/src/rtextures.c",
    "vendor/raylib/src/rmodels.c",
    "vendor/raylib/src/config.h",
    "vendor/raylib/src/raylib.h",
    "vendor/raylib/src/raymath.h",
    "vendor/raylib/src/rcamera.h",
    "vendor/raylib/src/rgestures.h",
    "vendor/raylib/src/rlgl.h",
    "vendor/raylib/src/platforms/rcore_desktop_rgfw.c",
    "vendor/raylib/src/external/RGFW/RGFW.h",
    "vendor/raylib/src/external/RGFW/deps/minigamepad.h",
    "vendor/raylib/src/external/glad.h",
    "vendor/raylib/src/external/rprand.h",
    "vendor/raylib/src/external/stb_image_resize2.h",
    "vendor/raylib/src/external/stb_perlin.h",
    "vendor/raylib/src/external/fix_win32_compatibility.h",
    "vendor/raylib/src/external/win32_clipboard.h",
    "vendor/x11/LICENSE",
    "vendor/x11/include/X11/X.h",
    "vendor/x11/include/X11/Xatom.h",
    "vendor/x11/include/X11/Xdefs.h",
    "vendor/x11/include/X11/Xfuncproto.h",
    "vendor/x11/include/X11/Xlib.h",
    "vendor/x11/include/X11/Xosdefs.h",
    "vendor/x11/include/X11/Xresource.h",
    "vendor/x11/include/X11/Xutil.h",
    "vendor/x11/include/X11/XKBlib.h",
    "vendor/x11/include/X11/cursorfont.h",
    "vendor/x11/include/X11/keysym.h",
    "vendor/x11/include/X11/keysymdef.h",
    "vendor/x11/include/X11/Xcursor/Xcursor.h",
    "vendor/x11/include/X11/extensions/XI2.h",
    "vendor/x11/include/X11/extensions/XInput2.h",
    "vendor/x11/include/X11/extensions/XKB.h",
    "vendor/x11/include/X11/extensions/XKBstr.h",
    "vendor/x11/include/X11/extensions/Xfixes.h",
    "vendor/x11/include/X11/extensions/Xge.h",
    "vendor/x11/include/X11/extensions/Xrandr.h",
    "vendor/x11/include/X11/extensions/Xrender.h",
    "vendor/x11/include/X11/extensions/randr.h",
    "vendor/x11/include/X11/extensions/render.h",
    "vendor/x11/include/X11/extensions/shape.h",
    "vendor/x11/include/X11/extensions/shapeconst.h",
    "vendor/x11/include/X11/extensions/sync.h",
    "vendor/x11/include/X11/extensions/syncconst.h",
    "vendor/x11/include/X11/extensions/xfixeswire.h",
    "vendor/x11/include/GL/gl.h",
    "vendor/x11/include/GL/glx.h",
    "vendor/x11/include/GL/glxext.h",
    "vendor/xdl/LICENSE",
    "vendor/xdl/XDL.h",
};

static const size_t k_raylib_file_count =
    sizeof(k_raylib_files) / sizeof(k_raylib_files[0]);

static const char *const k_example_01[] = {
    "/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0.\n"
    " * Example 01: Deterministic rigid-body drop + replay verification.\n"
    " *\n"
    " * Uses ONLY packages/zphysics and packages/zreplay (zero heap allocation,\n"
    " * zero external dependencies beyond libc and libm).\n"
    " */\n"
    "#include \"zphysics/zphysics.h\"\n"
    "#include \"zreplay/zreplay.h\"\n"
    "\n"
    "#include <inttypes.h>\n"
    "#include <math.h>\n"
    "#include <stdio.h>\n"
    "\n"
    "/* Try editing BALL_RESTITUTION (e.g. 0.78 -> 0.94) or GRAVITY_Y and\n"
    " * re-running `make` to see the bounce height and replay digest change. */\n"
    "#define GRAVITY_Y        (-9.81)\n"
    "#define BALL_RESTITUTION (0.78)\n"
    "#define INITIAL_DROP_Y   (4.50)\n"
    "#define SIM_TICKS        180u\n"
    "\n"
    "struct sim_state {\n"
    "    zphysics_body bodies[4];\n"
    "    zphysics_settings cfg;\n"
    "};\n"
    "\n"
    "static void sim_init(struct sim_state *s)\n"
    "{\n"
    "    s->bodies[0] = (zphysics_body){\n"
    "        .motion = ZPHYSICS_STATIC, .shape = ZPHYSICS_AABB,\n"
    "        .position = {0.0, -0.5, 0.0}, .half_extents = {20.0, 0.5, 20.0},\n"
    "        .friction = 0.5, .restitution = 0.9\n"
    "    };\n"
    "    for (int i = 1; i < 4; ++i) {\n"
    "        s->bodies[i] = (zphysics_body){\n"
    "            .motion = ZPHYSICS_DYNAMIC, .shape = ZPHYSICS_SPHERE,\n"
    "            .inv_mass = 1.0 / (double)i, .radius = 0.35,\n"
    "            .position = {(double)(i - 2) * 1.6, INITIAL_DROP_Y + 0.5 * i, 0.0},\n"
    "            .restitution = BALL_RESTITUTION, .friction = 0.3\n"
    "        };\n"
    "    }\n"
    "    s->cfg = (zphysics_settings){\n"
    "        .dt = 1.0 / 60.0, .gravity = {0.0, GRAVITY_Y, 0.0},\n"
    "        .damping = 0.01, .baumgarte = 0.25, .iterations = 8\n"
    "    };\n"
    "}\n",
    "\n"
    "static uint64_t sim_hash(const struct sim_state *s)\n"
    "{\n"
    "    int64_t q[9];\n"
    "    for (int i = 0; i < 3; ++i) {\n"
    "        q[i * 3 + 0] = llround(s->bodies[i + 1].position.x * 1e6);\n"
    "        q[i * 3 + 1] = llround(s->bodies[i + 1].position.y * 1e6);\n"
    "        q[i * 3 + 2] = llround(s->bodies[i + 1].velocity.y * 1e6);\n"
    "    }\n"
    "    return zreplay_fnv1a64(q, (uint32_t)sizeof(q));\n"
    "}\n"
    "\n"
    "static int sim_observe(void *ctx, uint32_t tick, const struct zreplay_input *in,\n"
    "                       uint64_t *state_hash)\n"
    "{\n"
    "    struct sim_state *s = (struct sim_state *)ctx;\n"
    "    if (in->buttons & 1u) {\n"
    "        s->bodies[1].velocity.y += 2.5;\n"
    "    }\n"
    "    zphysics_step(s->bodies, 4, NULL, 0, s->cfg);\n"
    "    *state_hash = sim_hash(s);\n"
    "    (void)tick;\n"
    "    return ZREPLAY_OK;\n"
    "}\n"
    "\n"
    "int main(void)\n"
    "{\n"
    "    struct sim_state run_a;\n"
    "    uint8_t stream[4096];\n"
    "    struct zreplay_recorder rec;\n"
    "    uint32_t stream_len = 0, diverge = 0;\n"
    "\n"
    "    sim_init(&run_a);\n"
    "    if (zreplay_recorder_init(&rec, stream, sizeof(stream), 60, 0x23u, 30) != ZREPLAY_OK) {\n"
    "        fprintf(stderr, \"01_hello_physics: recorder init failed\\n\");\n"
    "        return 1;\n"
    "    }\n"
    "    printf(\"=== 01_hello_physics (gravity=%.2f, restitution=%.2f) ===\\n\",\n"
    "           GRAVITY_Y, BALL_RESTITUTION);\n"
    "    for (uint32_t t = 0; t < SIM_TICKS; ++t) {\n"
    "        struct zreplay_input in = {.buttons = (t == 90u) ? 1u : 0u};\n"
    "        uint64_t h = 0;\n"
    "        sim_observe(&run_a, t, &in, &h);\n"
    "        if (zreplay_recorder_tick(&rec, &in, h) != ZREPLAY_OK) {\n"
    "            fprintf(stderr, \"01_hello_physics: record tick %u failed\\n\", t);\n"
    "            return 1;\n"
    "        }\n"
    "        if (t == 0u || t == 45u || t == 90u || t == 135u || t == SIM_TICKS - 1u) {\n"
    "            printf(\"tick %3u | ball1 y=%5.2f vy=%6.2f | ball2 y=%5.2f | ball3 y=%5.2f\\n\",\n"
    "                   t, run_a.bodies[1].position.y, run_a.bodies[1].velocity.y,\n"
    "                   run_a.bodies[2].position.y, run_a.bodies[3].position.y);\n"
    "        }\n"
    "    }\n"
    "    if (zreplay_recorder_finish(&rec, &stream_len) != ZREPLAY_OK) {\n"
    "        fprintf(stderr, \"01_hello_physics: recorder finish failed\\n\");\n"
    "        return 1;\n"
    "    }\n"
    "    struct sim_state run_b;\n"
    "    struct zreplay_info info;\n"
    "    sim_init(&run_b);\n"
    "    if (zreplay_validate_stream(stream, stream_len, &info) != ZREPLAY_OK ||\n"
    "        zreplay_verify_checksum(stream, stream_len, sim_observe, &run_b, &diverge) != ZREPLAY_OK) {\n"
    "        fprintf(stderr, \"01_hello_physics: replay verification failed at tick %u\\n\", diverge);\n"
    "        return 1;\n"
    "    }\n"
    "    printf(\"replay OK: %u ticks in %u bytes, stream digest=%016\" PRIx64 \"\\n\",\n"
    "           info.frame_count, stream_len, info.digest);\n"
    "    return 0;\n"
    "}\n",
    NULL
};

static const char *const k_example_02[] = {
    "/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0.\n"
    " * Example 02: Headless software-rasterized 3D cube written to frame.ppm.\n"
    " *\n"
    " * Uses ONLY packages/zmesh and packages/zrender (zero OS windowing APIs,\n"
    " * zero heap allocation; runs on headless Linux, macOS, and Windows).\n"
    " */\n"
    "#include \"zmesh/zmesh.h\"\n"
    "#include \"zrender/zrender.h\"\n"
    "\n"
    "#include <math.h>\n"
    "#include <stdio.h>\n"
    "#include <stdint.h>\n"
    "\n"
    "/* Try editing CUBE_YAW_DEG or CUBE_TINT_R/G/B and re-running `make`! */\n"
    "#define CUBE_YAW_DEG (34.0f)\n"
    "#define CUBE_TINT_R  (235u)\n"
    "#define CUBE_TINT_G  (120u)\n"
    "#define CUBE_TINT_B  (65u)\n"
    "\n"
    "enum { FB_W = 320, FB_H = 240 };\n"
    "\n"
    "static uint8_t g_rgba[FB_W * FB_H * 4];\n"
    "\n"
    "static void rot_y(const float in[3], float c, float s, float out[3])\n"
    "{\n"
    "    out[0] = c * in[0] + s * in[2];\n"
    "    out[1] = in[1];\n"
    "    out[2] = -s * in[0] + c * in[2];\n"
    "}\n"
    "\n"
    "static int project(const float vp[16], const float p[3],\n"
    "                   int32_t *sx, int32_t *sy, float *depth)\n"
    "{\n"
    "    float x = vp[0] * p[0] + vp[4] * p[1] + vp[8]  * p[2] + vp[12];\n"
    "    float y = vp[1] * p[0] + vp[5] * p[1] + vp[9]  * p[2] + vp[13];\n"
    "    float z = vp[2] * p[0] + vp[6] * p[1] + vp[10] * p[2] + vp[14];\n"
    "    float w = vp[3] * p[0] + vp[7] * p[1] + vp[11] * p[2] + vp[15];\n"
    "    if (w <= 0.001f)\n"
    "        return 0;\n"
    "    *sx = (int32_t)(((x / w) * 0.5f + 0.5f) * (float)(FB_W - 1));\n"
    "    *sy = (int32_t)((0.5f - (y / w) * 0.5f) * (float)(FB_H - 1));\n"
    "    *depth = z / w;\n"
    "    return 1;\n"
    "}\n",
    "\n"
    "static int write_ppm(const char *path, const zrender_fb *fb)\n"
    "{\n"
    "    FILE *f = fopen(path, \"wb\");\n"
    "    if (!f)\n"
    "        return 0;\n"
    "    if (fprintf(f, \"P6\\n%u %u\\n255\\n\", fb->width, fb->height) < 0) {\n"
    "        fclose(f);\n"
    "        return 0;\n"
    "    }\n"
    "    for (uint32_t i = 0; i < fb->width * fb->height; ++i) {\n"
    "        if (fwrite(&fb->rgba[i * 4u], 1, 3, f) != 3) {\n"
    "            fclose(f);\n"
    "            return 0;\n"
    "        }\n"
    "    }\n"
    "    return fclose(f) == 0;\n"
    "}\n"
    "\n"
    "int main(void)\n"
    "{\n"
    "    zmesh_vertex verts[64];\n"
    "    uint32_t indices[128];\n"
    "    zmesh_buf mesh = {verts, 64, 0, indices, 128, 0};\n"
    "    zrender_camera cam;\n"
    "    zrender_fb fb = {g_rgba, FB_W, FB_H};\n"
    "    const float eye[3] = {0.0f, 1.35f, 3.3f};\n"
    "    const float target[3] = {0.0f, 0.0f, 0.0f};\n"
    "    const float up[3] = {0.0f, 1.0f, 0.0f};\n"
    "    const float light[3] = {0.577f, 0.707f, 0.408f};\n"
    "\n"
    "    if (zmesh_gen_box(&mesh, 1.35f, 1.35f, 1.35f) != 0 ||\n"
    "        zmesh_compute_normals(&mesh) != 0 ||\n"
    "        !zrender_camera_perspective(&cam, 0.85f, (float)FB_W / (float)FB_H,\n"
    "                                    0.1f, 30.0f, eye, target, up)) {\n"
    "        fprintf(stderr, \"02_software_frame: scene init failed\\n\");\n"
    "        return 1;\n"
    "    }\n"
    "    zrender_raster_clear(&fb, 18, 22, 34, 255);\n"
    "    zrender_raster_rect(&fb, 0, FB_H * 2 / 3, FB_W, FB_H / 3, 28, 34, 48, 255);\n"
    "\n"
    "    const float rad = CUBE_YAW_DEG * 3.14159265f / 180.0f;\n"
    "    const float cs = cosf(rad), sn = sinf(rad);\n"
    "    uint32_t drawn = 0;\n"
    "    for (uint32_t t = 0; t + 2u < mesh.index_count; t += 3u) {\n"
    "        float wp[3][3], wn[3];\n"
    "        int32_t sx[3], sy[3];\n"
    "        float dz[3];\n"
    "        int ok = 1;\n"
    "        for (int k = 0; k < 3; ++k) {\n"
    "            rot_y(mesh.verts[mesh.indices[t + (uint32_t)k]].pos, cs, sn, wp[k]);\n"
    "            ok &= project(cam.view_proj, wp[k], &sx[k], &sy[k], &dz[k]);\n"
    "        }\n"
    "        if (!ok)\n"
    "            continue;\n"
    "        int64_t cross = (int64_t)(sx[1] - sx[0]) * (sy[2] - sy[0]) -\n"
    "                        (int64_t)(sy[1] - sy[0]) * (sx[2] - sx[0]);\n"
    "        if (cross >= 0)\n"
    "            continue;\n"
    "        rot_y(mesh.verts[mesh.indices[t]].nrm, cs, sn, wn);\n"
    "        float ndotl = wn[0] * light[0] + wn[1] * light[1] + wn[2] * light[2];\n"
    "        float shade = 0.24f + 0.76f * (ndotl > 0.0f ? ndotl : 0.0f);\n"
    "        zrender_raster_triangle_2d(&fb, sx[0], sy[0], sx[1], sy[1], sx[2], sy[2],\n"
    "                                   (uint8_t)(CUBE_TINT_R * shade),\n"
    "                                   (uint8_t)(CUBE_TINT_G * shade),\n"
    "                                   (uint8_t)(CUBE_TINT_B * shade), 255);\n"
    "        drawn++;\n"
    "    }\n"
    "    if (!write_ppm(\"frame.ppm\", &fb)) {\n"
    "        fprintf(stderr, \"02_software_frame: failed writing frame.ppm\\n\");\n"
    "        return 1;\n"
    "    }\n"
    "    printf(\"=== 02_software_frame (yaw=%.1f deg, tint=%u,%u,%u) ===\\n\",\n"
    "           CUBE_YAW_DEG, CUBE_TINT_R, CUBE_TINT_G, CUBE_TINT_B);\n"
    "    printf(\"rendered %u/%u triangles -> frame.ppm (%dx%d), checksum=0x%08x\\n\",\n"
    "           drawn, zmesh_triangle_count(&mesh), FB_W, FB_H,\n"
    "           zrender_fb_checksum(&fb));\n"
    "    return 0;\n"
    "}\n",
    NULL
};

static const char *const k_example_03[] = {
    "/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0.\n"
    " * Example 03: Real-time 3D moving cube window powered by zphysics + raylib.\n"
    " *\n"
    " * Controls: SPACE = bounce impulse, R = reset, ESC = quit.\n"
    " * Headless CI proof: ./03_moving_cube_window --headless\n"
    " */\n"
    "#include \"zphysics/zphysics.h\"\n"
    "#include \"raylib.h\"\n"
    "\n"
    "#include <math.h>\n"
    "#include <stdio.h>\n"
    "#include <stdlib.h>\n"
    "#include <string.h>\n"
    "\n"
    "/* Try editing CUBE_BOUNCE, CUBE_SPEED_X, or CUBE_COLOR and running\n"
    " * `make window-demo`! */\n"
    "#define CUBE_BOUNCE  (0.84)\n"
    "#define CUBE_SPEED_X (1.80)\n"
    "#define CUBE_COLOR   ORANGE\n"
    "\n"
    "struct demo_world {\n"
    "    zphysics_body bodies[2];\n"
    "    zphysics_settings cfg;\n"
    "    double dir_x;\n"
    "};\n"
    "\n"
    "static void world_reset(struct demo_world *w)\n"
    "{\n"
    "    w->bodies[0] = (zphysics_body){\n"
    "        .motion = ZPHYSICS_STATIC, .shape = ZPHYSICS_AABB,\n"
    "        .position = {0.0, -0.5, 0.0}, .half_extents = {10.0, 0.5, 10.0},\n"
    "        .friction = 0.2, .restitution = 0.95\n"
    "    };\n"
    "    w->bodies[1] = (zphysics_body){\n"
    "        .motion = ZPHYSICS_DYNAMIC, .shape = ZPHYSICS_AABB,\n"
    "        .inv_mass = 1.0, .position = {-2.5, 3.2, 0.0},\n"
    "        .velocity = {CUBE_SPEED_X, 0.0, 0.0},\n"
    "        .half_extents = {0.5, 0.5, 0.5},\n"
    "        .friction = 0.05, .restitution = CUBE_BOUNCE\n"
    "    };\n"
    "    w->cfg = (zphysics_settings){\n"
    "        .dt = 1.0 / 60.0, .gravity = {0.0, -9.81, 0.0},\n"
    "        .damping = 0.005, .baumgarte = 0.25, .iterations = 6\n"
    "    };\n"
    "    w->dir_x = CUBE_SPEED_X;\n"
    "}\n",
    "\n"
    "static void world_step(struct demo_world *w)\n"
    "{\n"
    "    if (w->bodies[1].position.x > 3.0)\n"
    "        w->dir_x = -fabs(CUBE_SPEED_X);\n"
    "    else if (w->bodies[1].position.x < -3.0)\n"
    "        w->dir_x = fabs(CUBE_SPEED_X);\n"
    "    w->bodies[1].velocity.x = w->dir_x;\n"
    "    zphysics_step(w->bodies, 2, NULL, 0, w->cfg);\n"
    "}\n"
    "\n"
    "int main(int argc, char **argv)\n"
    "{\n"
    "    int headless = 0;\n"
    "    double max_seconds = 0.0;\n"
    "    for (int i = 1; i < argc; ++i) {\n"
    "        if (strcmp(argv[i], \"--headless\") == 0)\n"
    "            headless = 1;\n"
    "        else if (strncmp(argv[i], \"--seconds=\", 10) == 0)\n"
    "            max_seconds = strtod(argv[i] + 10, NULL);\n"
    "    }\n"
    "    struct demo_world world;\n"
    "    world_reset(&world);\n"
    "    if (headless) {\n"
    "        for (int t = 0; t < 120; ++t)\n"
    "            world_step(&world);\n"
    "        printf(\"03_moving_cube_window headless OK: 120 ticks -> pos=(%.2f, %.2f, %.2f)\\n\",\n"
    "               world.bodies[1].position.x, world.bodies[1].position.y,\n"
    "               world.bodies[1].position.z);\n"
    "        return 0;\n"
    "    }\n"
    "    InitWindow(800, 500, \"Z23 Game SDK — Moving Cube (zphysics + raylib)\");\n"
    "    SetTargetFPS(60);\n"
    "    Camera3D cam = {\n"
    "        .position = {0.0f, 4.5f, 9.5f}, .target = {0.0f, 1.0f, 0.0f},\n"
    "        .up = {0.0f, 1.0f, 0.0f}, .fovy = 45.0f, .projection = CAMERA_PERSPECTIVE\n"
    "    };\n"
    "    double elapsed = 0.0;\n"
    "    while (!WindowShouldClose()) {\n"
    "        if (IsKeyPressed(KEY_SPACE))\n"
    "            world.bodies[1].velocity.y = 6.5;\n"
    "        if (IsKeyPressed(KEY_R))\n"
    "            world_reset(&world);\n"
    "        world_step(&world);\n"
    "        elapsed += 1.0 / 60.0;\n"
    "        if (max_seconds > 0.0 && elapsed >= max_seconds)\n"
    "            break;\n"
    "        Vector3 p = {(float)world.bodies[1].position.x,\n"
    "                     (float)world.bodies[1].position.y,\n"
    "                     (float)world.bodies[1].position.z};\n"
    "        BeginDrawing();\n"
    "        ClearBackground((Color){18, 22, 34, 255});\n"
    "        BeginMode3D(cam);\n"
    "        DrawGrid(16, 1.0f);\n"
    "        DrawCube(p, 1.0f, 1.0f, 1.0f, CUBE_COLOR);\n"
    "        DrawCubeWires(p, 1.0f, 1.0f, 1.0f, RAYWHITE);\n"
    "        EndMode3D();\n"
    "        DrawText(\"Z23 Game SDK: zphysics + raylib (SPACE=bounce, R=reset, ESC=quit)\",\n"
    "                 16, 14, 18, RAYWHITE);\n"
    "        DrawText(TextFormat(\"cube=(%.2f, %.2f)  fps=%d\", p.x, p.y, GetFPS()),\n"
    "                 16, 40, 18, LIGHTGRAY);\n"
    "        EndDrawing();\n"
    "    }\n"
    "    CloseWindow();\n"
    "    return 0;\n"
    "}\n",
    NULL
};

static const char *const k_sdk_makefile[] = {
    "# Copyright 2026 Rhett Creighton. Licensed under Apache-2.0.\n"
    "# Standalone Z23 C23 Game SDK Makefile — zero dependencies on the Z23 repo.\n"
    "\n"
    "HOST_OS ?= $(shell uname -s)\n"
    "ifeq ($(HOST_OS),Darwin)\n"
    "  CC ?= clang\n"
    "else\n"
    "  CC ?= cc\n"
    "endif\n"
    "AR ?= ar\n"
    "\n"
    "ifneq ($(filter MINGW% MSYS% CYGWIN%,$(HOST_OS)),)\n"
    "  EXE := .exe\n"
    "else\n"
    "  EXE :=\n"
    "endif\n"
    "\n"
    "C_STD := $(shell printf 'int main(void){return 0;}' | $(CC) -std=c23 -fsyntax-only -x c - >/dev/null 2>&1 && printf c23 || printf c2x)\n"
    "CFLAGS ?= -std=$(C_STD) -O2 -Wall -Wextra -Werror -pedantic -ffp-contract=off\n"
    "LDLIBS := -lm\n"
    "\n"
    "BUILD_DIR := build\n"
    "OBJ_DIR := $(BUILD_DIR)/obj\n"
    "LIB_DIR := $(BUILD_DIR)/lib\n"
    "BIN_DIR := $(BUILD_DIR)/bin\n"
    "\n"
    "PACKAGES := zmath zphysics zcollision zcloth zobjmesh zmesh zrender zmaterial \\\n"
    "            zanim zcharacter zaudio zterrain zweather zinput zcamera zhud \\\n"
    "            zsession zreplicate zreplay zplaytest\n"
    "\n"
    "EX01_BIN := $(BIN_DIR)/01_hello_physics$(EXE)\n"
    "EX02_BIN := $(BIN_DIR)/02_software_frame$(EXE)\n"
    "EX03_BIN := $(BIN_DIR)/03_moving_cube_window$(EXE)\n"
    "\n"
    ".PHONY: all examples build-examples test packages window-demo run-window-demo clean\n"
    "\n"
    "all: examples\n"
    "\n"
    "build-examples: $(EX01_BIN) $(EX02_BIN)\n"
    "\n"
    "examples: build-examples\n"
    "\t$(EX01_BIN)\n"
    "\t$(EX02_BIN)\n"
    "\n",
    "# Per-package static libraries (incremental object builds)\n"
    "define PKG_RULES\n"
    "$(1)_SRCS := $$(sort $$(wildcard packages/$(1)/src/*.c))\n"
    "$(1)_OBJS := $$(patsubst packages/$(1)/src/%.c,$(OBJ_DIR)/pkg/$(1)/%.o,$$($(1)_SRCS))\n"
    "$(OBJ_DIR)/pkg/$(1)/%.o: packages/$(1)/src/%.c\n"
    "\t@mkdir -p $$(@D)\n"
    "\t$(CC) $(CFLAGS) -Ipackages/$(1)/include -c $$< -o $$@\n"
    "$(LIB_DIR)/lib$(1).a: $$($(1)_OBJS)\n"
    "\t@mkdir -p $$(@D)\n"
    "\t@rm -f $$@\n"
    "\t$(AR) rcs $$@ $$^\n"
    "$(BIN_DIR)/pkg_$(1)$(EXE): packages/$(1)/app/main.c $(LIB_DIR)/lib$(1).a\n"
    "\t@mkdir -p $$(@D)\n"
    "\t$(CC) $(CFLAGS) -Ipackages/$(1)/include $$< $(LIB_DIR)/lib$(1).a $(LDLIBS) -o $$@\n"
    "$(BIN_DIR)/test_$(1)$(EXE): packages/$(1)/tests/test_$(1).c $(LIB_DIR)/lib$(1).a\n"
    "\t@mkdir -p $$(@D)\n"
    "\t$(CC) $(CFLAGS) -Ipackages/$(1)/include $$< $(LIB_DIR)/lib$(1).a $(LDLIBS) -o $$@\n"
    "endef\n"
    "$(foreach p,$(PACKAGES),$(eval $(call PKG_RULES,$(p))))\n"
    "\n"
    "packages: $(foreach p,$(PACKAGES),$(LIB_DIR)/lib$(p).a $(BIN_DIR)/pkg_$(p)$(EXE))\n"
    "\t@echo \"Built all $(words $(PACKAGES)) static libraries and CLI demos under $(BUILD_DIR)/\"\n"
    "\n"
    "$(OBJ_DIR)/examples/01_hello_physics.o: examples/01_hello_physics.c\n"
    "\t@mkdir -p $(@D)\n"
    "\t$(CC) $(CFLAGS) -Ipackages/zphysics/include -Ipackages/zreplay/include -c $< -o $@\n"
    "\n"
    "$(EX01_BIN): $(OBJ_DIR)/examples/01_hello_physics.o $(LIB_DIR)/libzphysics.a $(LIB_DIR)/libzreplay.a\n"
    "\t@mkdir -p $(@D)\n"
    "\t$(CC) $(CFLAGS) $^ $(LDLIBS) -o $@\n"
    "\n"
    "$(OBJ_DIR)/examples/02_software_frame.o: examples/02_software_frame.c\n"
    "\t@mkdir -p $(@D)\n"
    "\t$(CC) $(CFLAGS) -Ipackages/zmesh/include -Ipackages/zrender/include -c $< -o $@\n"
    "\n"
    "$(EX02_BIN): $(OBJ_DIR)/examples/02_software_frame.o $(LIB_DIR)/libzmesh.a $(LIB_DIR)/libzrender.a\n"
    "\t@mkdir -p $(@D)\n"
    "\t$(CC) $(CFLAGS) $^ $(LDLIBS) -o $@\n"
    "\n",
    "# Optional real-time 3D window demo (vendored minimal raylib + RGFW)\n"
    "ifeq ($(HOST_OS),Darwin)\n"
    "  WINDOW_CPPFLAGS :=\n"
    "  WINDOW_LIBS := -framework Cocoa -framework IOKit -framework OpenGL \\\n"
    "                 -framework CoreVideo -framework CoreFoundation -lm\n"
    "else ifneq ($(filter MINGW% MSYS% CYGWIN%,$(HOST_OS)),)\n"
    "  WINDOW_CPPFLAGS := -D_WIN32_WINNT=0x0A00 -DWIN32_LEAN_AND_MEAN\n"
    "  WINDOW_LIBS := -lgdi32 -lopengl32 -lwinmm -lshell32 -lws2_32 -lm\n"
    "else\n"
    "  WINDOW_CPPFLAGS := -DRGFW_USE_XDL -Ivendor/x11/include -Ivendor/xdl\n"
    "  WINDOW_LIBS := -lm -lpthread -ldl\n"
    "endif\n"
    "\n"
    "RAYLIB_CPPFLAGS := -DPLATFORM_DESKTOP_RGFW -DGRAPHICS_API_OPENGL_33 \\\n"
    "  -DSUPPORT_MODULE_RSHAPES=1 -DSUPPORT_MODULE_RTEXT=1 \\\n"
    "  -DSUPPORT_MODULE_RTEXTURES=1 -DSUPPORT_MODULE_RMODELS=1 \\\n"
    "  -DSUPPORT_MODULE_RAUDIO=0 -DSUPPORT_FILEFORMAT_PNG=0 \\\n"
    "  -DSUPPORT_FILEFORMAT_BMP=0 -DSUPPORT_FILEFORMAT_TGA=0 \\\n"
    "  -DSUPPORT_FILEFORMAT_JPG=0 -DSUPPORT_FILEFORMAT_GIF=0 \\\n"
    "  -DSUPPORT_FILEFORMAT_QOI=0 -DSUPPORT_FILEFORMAT_PEP=0 \\\n"
    "  -DSUPPORT_FILEFORMAT_PSD=0 -DSUPPORT_FILEFORMAT_DDS=0 \\\n"
    "  -DSUPPORT_FILEFORMAT_HDR=0 -DSUPPORT_FILEFORMAT_PIC=0 \\\n"
    "  -DSUPPORT_FILEFORMAT_PNM=0 -DSUPPORT_FILEFORMAT_KTX=0 \\\n"
    "  -DSUPPORT_FILEFORMAT_ASTC=0 -DSUPPORT_FILEFORMAT_PKM=0 \\\n"
    "  -DSUPPORT_FILEFORMAT_PVR=0 -DSUPPORT_FILEFORMAT_TTF=0 \\\n"
    "  -DSUPPORT_FILEFORMAT_FNT=0 -DSUPPORT_FILEFORMAT_BDF=0 \\\n"
    "  -DSUPPORT_FILEFORMAT_OBJ=0 -DSUPPORT_FILEFORMAT_MTL=0 \\\n"
    "  -DSUPPORT_FILEFORMAT_IQM=0 -DSUPPORT_FILEFORMAT_GLTF=0 \\\n"
    "  -DSUPPORT_FILEFORMAT_VOX=0 -DSUPPORT_FILEFORMAT_M3D=0 \\\n"
    "  -DSUPPORT_IMAGE_EXPORT=0 -DSUPPORT_SCREEN_CAPTURE=0 \\\n"
    "  -DSUPPORT_MESH_GENERATION=0 -DSUPPORT_COMPRESSION_API=0 \\\n"
    "  -Ivendor/raylib/src $(WINDOW_CPPFLAGS)\n"
    "\n"
    "RAYLIB_SRCS := vendor/raylib/src/rcore.c vendor/raylib/src/rshapes.c \\\n"
    "               vendor/raylib/src/rtext.c vendor/raylib/src/rtextures.c \\\n"
    "               vendor/raylib/src/rmodels.c\n"
    "RAYLIB_OBJS := $(patsubst vendor/raylib/src/%.c,$(OBJ_DIR)/raylib/%.o,$(RAYLIB_SRCS))\n"
    "RAYLIB_LIB := $(LIB_DIR)/libz23raylib.a\n"
    "\n"
    "$(OBJ_DIR)/raylib/%.o: vendor/raylib/src/%.c\n"
    "\t@mkdir -p $(@D)\n"
    "\t$(CC) -std=$(C_STD) -O2 $(RAYLIB_CPPFLAGS) -c $< -o $@\n"
    "\n"
    "$(RAYLIB_LIB): $(RAYLIB_OBJS)\n"
    "\t@mkdir -p $(@D)\n"
    "\t@rm -f $@\n"
    "\t$(AR) rcs $@ $^\n"
    "\n"
    "$(OBJ_DIR)/examples/03_moving_cube_window.o: examples/03_moving_cube_window.c\n"
    "\t@mkdir -p $(@D)\n"
    "\t$(CC) $(CFLAGS) -Ipackages/zphysics/include -Ivendor/raylib/src -c $< -o $@\n"
    "\n"
    "$(EX03_BIN): $(OBJ_DIR)/examples/03_moving_cube_window.o $(LIB_DIR)/libzphysics.a $(RAYLIB_LIB)\n"
    "\t@mkdir -p $(@D)\n"
    "\t$(CC) $(CFLAGS) $^ $(WINDOW_LIBS) -o $@\n"
    "\n"
    "window-demo: $(EX03_BIN)\n"
    "\t@echo \"Built $(EX03_BIN) (run it directly, or pass --headless to test without a display)\"\n"
    "\n"
    "run-window-demo: $(EX03_BIN)\n"
    "\t$(EX03_BIN)\n"
    "\n"
    "test: $(foreach p,$(PACKAGES),$(BIN_DIR)/test_$(p)$(EXE)) build-examples\n"
    "\t@set -e; for p in $(PACKAGES); do \\\n"
    "\t  printf 'TEST %-12s ... ' \"$$p\"; \\\n"
    "\t  if \"$(BIN_DIR)/test_$${p}$(EXE)\" >/dev/null 2>&1; then \\\n"
    "\t    echo \"PASS\"; \\\n"
    "\t  else \\\n"
    "\t    echo \"FAIL\"; \"$(BIN_DIR)/test_$${p}$(EXE)\"; exit 1; \\\n"
    "\t  fi; \\\n"
    "\tdone\n"
    "\t$(EX01_BIN)\n"
    "\t$(EX02_BIN)\n"
    "\t@test -s frame.ppm && echo \"PASS frame.ppm written\"\n"
    "\t@echo \"ALL 20 PACKAGES + 2 EXAMPLES PASSED\"\n"
    "\n"
    "clean:\n"
    "\trm -rf $(BUILD_DIR) frame.ppm\n",
    NULL
};

static const char *const k_sdk_readme[] = {
    "# Z23 C23 Game SDK (Standalone)\n"
    "\n"
    "A self-contained, zero-dependency bundle of **20 caller-owned ISO C23 game\n"
    "packages** extracted from Z23, plus runnable examples and an optional\n"
    "minimal vendored raylib/RGFW windowing layer.\n"
    "\n"
    "- **Zero heap allocations** across all 20 packages (caller owns every buffer).\n"
    "- **Zero dependencies** beyond standard C23 (`libc` + `libm`).\n"
    "- **Completely standalone** — no node, blockchain, or external package manager required.\n"
    "- **Permissive licensing** — Apache-2.0 for all 20 packages and examples;\n"
    "  zlib / MIT for optional vendored raylib/RGFW/X11 headers under `vendor/`.\n"
    "\n"
    "## 5-Minute Quickstart\n"
    "\n"
    "Requires any C23/C2x compiler (`gcc` or `clang`) and `make`:\n"
    "\n"
    "```sh\n"
    "# 1. Build and run the two zero-windowing C23 examples (~1 second)\n"
    "make\n"
    "\n"
    "# 2. Run all 20 package unit-test suites + examples\n"
    "make test\n"
    "\n"
    "# 3. Optional: build the real-time 3D moving-cube window (raylib + zphysics)\n"
    "make window-demo\n"
    "./build/bin/03_moving_cube_window --headless   # headless trajectory proof\n"
    "./build/bin/03_moving_cube_window              # open interactive 3D window\n"
    "```\n"
    "\n"
    "## One-Line Edit Walkthrough\n"
    "\n"
    "1. Open `examples/01_hello_physics.c` and change:\n"
    "   `#define BALL_RESTITUTION (0.78)` to `#define BALL_RESTITUTION (0.94)`.\n"
    "2. Run `make` — only `01_hello_physics.c` recompiles (typically <200 ms),\n"
    "   and you immediately see higher bounce positions and a new deterministic\n"
    "   replay stream digest.\n"
    "3. Open `examples/02_software_frame.c`, edit `CUBE_YAW_DEG` or `CUBE_TINT_R/G/B`,\n"
    "   and re-run `make` to regenerate `frame.ppm` with a new checksum.\n"
    "\n",
    "## Embed a Single Package in Your Own C Project\n"
    "\n"
    "Every package is self-contained under `packages/<name>/`. Copy that single\n"
    "folder into your project and compile it directly with one command:\n"
    "\n"
    "```sh\n"
    "cc -std=c23 -O2 -Ipackages/zphysics/include \\\n"
    "   packages/zphysics/app/main.c packages/zphysics/src/*.c -lm -o physics_demo\n"
    "./physics_demo\n"
    "```\n"
    "\n"
    "## Included 20 C23 Game Packages\n"
    "\n"
    "| Package | Purpose |\n"
    "| :--- | :--- |\n"
    "| `zmath` | Overflow-checked integer arithmetic and small number theory |\n"
    "| `zphysics` | 3D rigid-body dynamics, sweep-and-prune broadphase, constraints, raycasts |\n"
    "| `zcollision` | Validated primitive/convex overlap, OBB manifolds, GJK/EPA, CCD, fracture |\n"
    "| `zcloth` | Caller-owned XPBD cloth and tetrahedral soft-body solver |\n"
    "| `zobjmesh` | Zero-heap Wavefront OBJ/MTL parser, normal & tangent builder |\n"
    "| `zmesh` | Procedural triangle meshes (box, sphere, cylinder, plane, torus) + LOD |\n"
    "| `zrender` | Perspective/ortho cameras, frustum culling, draw-queue sort/batch, rasterizer, UI flex |\n"
    "| `zmaterial` | Metallic-roughness PBR presets, BRDF evaluation, procedural RGBA8 textures |\n"
    "| `zanim` | Skeletal animation, dual-quaternion skinning, IK, pose graphs |\n"
    "| `zcharacter` | Kinematic capsule controller and avatar appearance rig |\n"
    "| `zaudio` | Fixed-capacity 64-voice spatial audio mixer and clip playback |\n"
    "| `zterrain` | Ridged-noise terrain, hydraulic erosion, CDLOD, bilinear ray queries |\n"
    "| `zweather` | Ephemeris sky, weather states, surface wind and ground simulation |\n"
    "| `zinput` | Action-mapped controller/keyboard input, buffering, stick response curves |\n"
    "| `zcamera` | Spring camera rig, screen shake, and director transitions |\n"
    "| `zhud` | Anchor/stack HUD layout, 3D-to-screen bubbles, minimap radar, popups |\n"
    "| `zsession` | Deterministic multiplayer session and live-ops state primitives |\n"
    "| `zreplicate` | Bitpacked delta snapshots, interest management, prediction/reconciliation |\n"
    "| `zreplay` | Fixed-tick input recording, keyframe seeking, checksum verification, diffing |\n"
    "| `zplaytest` | Deterministic playtest tape, integer frame profiler, and scenario oracles |\n"
    "\n"
    "## Licenses\n"
    "\n"
    "- `LICENSE` and `NOTICE`: Apache License 2.0 (all 20 packages, examples, Makefile).\n"
    "- `licenses/RAYLIB_LICENSE.txt`: zlib License (optional `vendor/raylib/`).\n"
    "- `licenses/XDL_LICENSE.txt`: zlib License (optional `vendor/xdl/`).\n"
    "- `licenses/X11_LICENSE.txt`: MIT/X11 License (optional Linux compile-time headers in `vendor/x11/`).\n",
    NULL
};

static int sdk_path_join(char *out, size_t cap, const char *a, const char *b)
{
    int n = snprintf(out, cap, "%s/%s", a, b);
    if (n < 0 || (size_t)n >= cap) {
        fprintf(stderr, "export_game_sdk: path too long: %s/%s\n", a, b);
        return -1;
    }
    return 0;
}

enum sdk_kind { SDK_KIND_NONE = 0, SDK_KIND_REG = 1, SDK_KIND_DIR = 2 };

static enum sdk_kind sdk_path_kind(const char *path)
{
    struct stat st;
    if (stat(path, &st) != 0)
        return SDK_KIND_NONE;
    if (S_ISREG(st.st_mode))
        return SDK_KIND_REG;
    if (S_ISDIR(st.st_mode))
        return SDK_KIND_DIR;
    return SDK_KIND_NONE;
}

static int sdk_mkdir_one(const char *path)
{
    int rc;
#ifdef _WIN32
    rc = _mkdir(path);
#else
    rc = mkdir(path, 0755);
#endif
    if (rc == 0 || errno == EEXIST)
        return 0;
    fprintf(stderr, "export_game_sdk: mkdir %s failed: %s\n",
            path, strerror(errno));
    return -1;
}

static int sdk_mkdir_p(const char *dir)
{
    char tmp[SDK_PATH_CAP];
    size_t len = strlen(dir);
    if (len == 0 || len >= sizeof(tmp)) {
        fprintf(stderr, "export_game_sdk: invalid directory path\n");
        return -1;
    }
    memcpy(tmp, dir, len + 1);
    while (len > 1 && (tmp[len - 1] == '/' || tmp[len - 1] == '\\'))
        tmp[--len] = '\0';
    for (size_t i = 1; i < len; ++i) {
        if (tmp[i] != '/' && tmp[i] != '\\')
            continue;
        if (i == 2 && tmp[1] == ':')
            continue;
        char saved = tmp[i];
        tmp[i] = '\0';
        if (sdk_mkdir_one(tmp) != 0)
            return -1;
        tmp[i] = saved;
    }
    return sdk_mkdir_one(tmp);
}

static int sdk_ensure_parent(const char *path)
{
    const char *slash = strrchr(path, '/');
    const char *bslash = strrchr(path, '\\');
    if (bslash && (!slash || bslash > slash))
        slash = bslash;
    if (!slash || slash == path)
        return 0;
    char parent[SDK_PATH_CAP];
    size_t len = (size_t)(slash - path);
    if (len >= sizeof(parent)) {
        fprintf(stderr, "export_game_sdk: parent path too long\n");
        return -1;
    }
    memcpy(parent, path, len);
    parent[len] = '\0';
    return sdk_mkdir_p(parent);
}

static int sdk_record_emitted(const char *rel)
{
    if (g_emitted.count >= SDK_MAX_FILES) {
        fprintf(stderr, "export_game_sdk: file count exceeds %d\n",
                SDK_MAX_FILES);
        return -1;
    }
    size_t len = strlen(rel);
    if (len == 0 || len >= SDK_REL_CAP) {
        fprintf(stderr, "export_game_sdk: relative path too long: %s\n", rel);
        return -1;
    }
    memcpy(g_emitted.paths[g_emitted.count++], rel, len + 1);
    return 0;
}

static int sdk_copy_file(const char *src, const char *out_dir, const char *rel)
{
    char dst[SDK_PATH_CAP];
    if (sdk_path_kind(src) != SDK_KIND_REG) {
        fprintf(stderr, "export_game_sdk: missing required input: %s\n", src);
        return -1;
    }
    if (sdk_path_join(dst, sizeof(dst), out_dir, rel) != 0 ||
        sdk_ensure_parent(dst) != 0)
        return -1;
    FILE *in = fopen(src, "rb");
    if (!in) {
        fprintf(stderr, "export_game_sdk: open %s failed: %s\n",
                src, strerror(errno));
        return -1;
    }
    FILE *out = fopen(dst, "wb");
    if (!out) {
        fprintf(stderr, "export_game_sdk: create %s failed: %s\n",
                dst, strerror(errno));
        fclose(in);
        return -1;
    }
    for (;;) {
        size_t n = fread(g_io_buf, 1, sizeof(g_io_buf), in);
        if (n > 0 && fwrite(g_io_buf, 1, n, out) != n) {
            fprintf(stderr, "export_game_sdk: write %s failed\n", dst);
            fclose(in);
            fclose(out);
            return -1;
        }
        if (n < sizeof(g_io_buf)) {
            if (ferror(in)) {
                fprintf(stderr, "export_game_sdk: read %s failed\n", src);
                fclose(in);
                fclose(out);
                return -1;
            }
            break;
        }
    }
    if (fclose(in) != 0 || fclose(out) != 0) {
        fprintf(stderr, "export_game_sdk: close failed for %s\n", dst);
        return -1;
    }
    return sdk_record_emitted(rel);
}

static int sdk_write_chunks(const char *out_dir, const char *rel,
                            const char *const *chunks)
{
    char dst[SDK_PATH_CAP];
    if (sdk_path_join(dst, sizeof(dst), out_dir, rel) != 0 ||
        sdk_ensure_parent(dst) != 0)
        return -1;
    FILE *f = fopen(dst, "wb");
    if (!f) {
        fprintf(stderr, "export_game_sdk: create %s failed: %s\n",
                dst, strerror(errno));
        return -1;
    }
    for (size_t i = 0; chunks[i] != NULL; ++i) {
        size_t len = strlen(chunks[i]);
        if (fwrite(chunks[i], 1, len, f) != len) {
            fprintf(stderr, "export_game_sdk: write %s failed\n", dst);
            fclose(f);
            return -1;
        }
    }
    if (fclose(f) != 0) {
        fprintf(stderr, "export_game_sdk: close %s failed\n", dst);
        return -1;
    }
    return sdk_record_emitted(rel);
}

static int sdk_name_cmp(const void *a, const void *b)
{
    return strcmp((const char *)a, (const char *)b);
}

static int sdk_list_sorted_dir(const char *src_dir, struct sdk_dir_names *out)
{
    DIR *dp = opendir(src_dir);
    if (!dp) {
        fprintf(stderr, "export_game_sdk: opendir %s failed: %s\n",
                src_dir, strerror(errno));
        return -1;
    }
    out->count = 0;
    struct dirent *de;
    while ((de = readdir(dp)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0)
            continue;
        size_t len = strlen(de->d_name);
        if (out->count >= SDK_DIR_NAMES_MAX || len >= SDK_NAME_CAP) {
            fprintf(stderr, "export_game_sdk: directory too large: %s\n",
                    src_dir);
            closedir(dp);
            return -1;
        }
        memcpy(out->names[out->count++], de->d_name, len + 1);
    }
    closedir(dp);
    if (out->count > 1)
        qsort(out->names, out->count, sizeof(out->names[0]), sdk_name_cmp);
    return 0;
}

static int sdk_copy_tree(const char *src_dir, const char *out_dir,
                         const char *dst_rel_dir, size_t *c_src_count,
                         unsigned depth)
{
    if (depth > 16u) {
        fprintf(stderr, "export_game_sdk: directory depth limit exceeded: %s\n",
                src_dir);
        return -1;
    }
    struct sdk_dir_names entries;
    if (sdk_list_sorted_dir(src_dir, &entries) != 0)
        return -1;
    for (size_t i = 0; i < entries.count; ++i) {
        char child_src[SDK_PATH_CAP];
        char child_rel[SDK_REL_CAP];
        if (sdk_path_join(child_src, sizeof(child_src), src_dir,
                          entries.names[i]) != 0 ||
            sdk_path_join(child_rel, sizeof(child_rel), dst_rel_dir,
                          entries.names[i]) != 0)
            return -1;
        enum sdk_kind kind = sdk_path_kind(child_src);
        if (kind == SDK_KIND_DIR) {
            if (sdk_copy_tree(child_src, out_dir, child_rel, c_src_count,
                              depth + 1u) != 0)
                return -1;
        } else if (kind == SDK_KIND_REG) {
            size_t n = strlen(entries.names[i]);
            if (n > 2 && strcmp(entries.names[i] + n - 2, ".c") == 0)
                (*c_src_count)++;
            if (sdk_copy_file(child_src, out_dir, child_rel) != 0)
                return -1;
        }
    }
    return 0;
}

static int sdk_verify_package_contract(const char *pkg_dir, const char *pkg)
{
    char req[SDK_PATH_CAP];
    const char *fixed[] = {"LICENSE", "README.md", "zcode-package.json",
                           "app/main.c"};
    for (size_t i = 0; i < sizeof(fixed) / sizeof(fixed[0]); ++i) {
        if (sdk_path_join(req, sizeof(req), pkg_dir, fixed[i]) != 0 ||
            sdk_path_kind(req) != SDK_KIND_REG) {
            fprintf(stderr, "export_game_sdk: package %s missing %s\n",
                    pkg, fixed[i]);
            return -1;
        }
    }
    int n1 = snprintf(req, sizeof(req), "%s/include/%s/%s.h",
                      pkg_dir, pkg, pkg);
    if (n1 < 0 || (size_t)n1 >= sizeof(req) || sdk_path_kind(req) != SDK_KIND_REG) {
        fprintf(stderr, "export_game_sdk: package %s missing public header\n",
                pkg);
        return -1;
    }
    int n2 = snprintf(req, sizeof(req), "%s/tests/test_%s.c", pkg_dir, pkg);
    if (n2 < 0 || (size_t)n2 >= sizeof(req) || sdk_path_kind(req) != SDK_KIND_REG) {
        fprintf(stderr, "export_game_sdk: package %s missing test suite\n",
                pkg);
        return -1;
    }
    return 0;
}

static int sdk_export_packages(const char *repo_dir, const char *out_dir)
{
    for (size_t i = 0; i < k_package_count; ++i) {
        const char *pkg = k_packages[i];
        char src_dir[SDK_PATH_CAP];
        char rel_dir[SDK_REL_CAP];
        int n1 = snprintf(src_dir, sizeof(src_dir),
                          "%s/contexts/commons/packages/%s", repo_dir, pkg);
        int n2 = snprintf(rel_dir, sizeof(rel_dir), "packages/%s", pkg);
        if (n1 < 0 || (size_t)n1 >= sizeof(src_dir) ||
            n2 < 0 || (size_t)n2 >= sizeof(rel_dir)) {
            fprintf(stderr, "export_game_sdk: package path overflow: %s\n",
                    pkg);
            return -1;
        }
        if (sdk_verify_package_contract(src_dir, pkg) != 0)
            return -1;
        size_t c_count = 0;
        if (sdk_copy_tree(src_dir, out_dir, rel_dir, &c_count, 0u) != 0)
            return -1;
        if (c_count == 0) {
            fprintf(stderr, "export_game_sdk: package %s has no .c files\n",
                    pkg);
            return -1;
        }
    }
    return 0;
}

static int sdk_export_vendor(const char *repo_dir, const char *out_dir)
{
    for (size_t i = 0; i < k_raylib_file_count; ++i) {
        char src[SDK_PATH_CAP];
        if (sdk_path_join(src, sizeof(src), repo_dir, k_raylib_files[i]) != 0)
            return -1;
        if (sdk_copy_file(src, out_dir, k_raylib_files[i]) != 0)
            return -1;
    }
    return 0;
}

static int sdk_export_licenses(const char *repo_dir, const char *out_dir)
{
    static const char *const pairs[][2] = {
        {"LICENSE", "LICENSE"},
        {"NOTICE", "NOTICE"},
        {"vendor/raylib/LICENSE", "licenses/RAYLIB_LICENSE.txt"},
        {"vendor/x11/LICENSE", "licenses/X11_LICENSE.txt"},
        {"vendor/xdl/LICENSE", "licenses/XDL_LICENSE.txt"},
    };
    for (size_t i = 0; i < sizeof(pairs) / sizeof(pairs[0]); ++i) {
        char src[SDK_PATH_CAP];
        if (sdk_path_join(src, sizeof(src), repo_dir, pairs[i][0]) != 0)
            return -1;
        if (sdk_copy_file(src, out_dir, pairs[i][1]) != 0)
            return -1;
    }
    return 0;
}

static bool sdk_read_first_line(const char *path, char *out, size_t cap)
{
    FILE *f = fopen(path, "rb");
    if (!f)
        return false;
    bool ok = fgets(out, (int)cap, f) != NULL;
    fclose(f);
    if (ok) {
        size_t n = strlen(out);
        while (n > 0 && (out[n - 1] == '\n' || out[n - 1] == '\r' ||
                         out[n - 1] == ' ' || out[n - 1] == '\t'))
            out[--n] = '\0';
    }
    return ok;
}

static void sdk_copy_str(char *dst, size_t cap, const char *src)
{
    if (cap == 0)
        return;
    size_t n = strlen(src);
    if (n >= cap)
        n = cap - 1;
    memcpy(dst, src, n);
    dst[n] = '\0';
}

static bool sdk_lookup_packed_ref(const char *gitdir, const char *ref,
                                  char *sha, size_t cap)
{
    char packed[SDK_PATH_CAP];
    if (sdk_path_join(packed, sizeof(packed), gitdir, "packed-refs") != 0)
        return false;
    FILE *f = fopen(packed, "rb");
    if (!f)
        return false;
    char line[512];
    bool found = false;
    while (fgets(line, (int)sizeof(line), f)) {
        size_t len = strlen(line);
        while (len > 0 && (line[len - 1] == '\n' || line[len - 1] == '\r' ||
                           line[len - 1] == ' ' || line[len - 1] == '\t'))
            line[--len] = '\0';
        if (line[0] == '#' || line[0] == '^' || len <= 41)
            continue;
        if (line[40] == ' ' && strcmp(line + 41, ref) == 0 && cap > 40) {
            memcpy(sha, line, 40);
            sha[40] = '\0';
            found = true;
            break;
        }
    }
    fclose(f);
    return found;
}

static bool sdk_resolve_gitdir(const char *repo_dir, char *gitdir, size_t cap)
{
    char dotgit[SDK_PATH_CAP];
    char line[512];
    if (sdk_path_join(dotgit, sizeof(dotgit), repo_dir, ".git") != 0)
        return false;
    if (sdk_path_kind(dotgit) == SDK_KIND_DIR) {
        sdk_copy_str(gitdir, cap, dotgit);
        return true;
    }
    if (!sdk_read_first_line(dotgit, line, sizeof(line)) ||
        strncmp(line, "gitdir: ", 8) != 0)
        return false;
    const char *target = line + 8;
    if (target[0] == '/' || (isalpha((unsigned char)target[0]) && target[1] == ':')) {
        sdk_copy_str(gitdir, cap, target);
        return true;
    }
    return sdk_path_join(gitdir, cap, repo_dir, target) == 0;
}

static bool sdk_read_loose_ref(const char *base_dir, const char *ref,
                               char *sha, size_t cap)
{
    char ref_path[SDK_PATH_CAP];
    char line[512];
    if (sdk_path_join(ref_path, sizeof(ref_path), base_dir, ref) != 0 ||
        !sdk_read_first_line(ref_path, line, sizeof(line)))
        return false;
    sdk_copy_str(sha, cap, line);
    return true;
}

static void sdk_resolve_ref_in_gitdir(const char *gitdir, const char *ref,
                                      char *sha, size_t cap)
{
    if (sdk_read_loose_ref(gitdir, ref, sha, cap))
        return;
    char commondir_path[SDK_PATH_CAP];
    char line[512];
    char common[SDK_PATH_CAP];
    if (sdk_path_join(commondir_path, sizeof(commondir_path), gitdir, "commondir") == 0 &&
        sdk_read_first_line(commondir_path, line, sizeof(line)) &&
        sdk_path_join(common, sizeof(common), gitdir, line) == 0) {
        if (!sdk_read_loose_ref(common, ref, sha, cap))
            (void)sdk_lookup_packed_ref(common, ref, sha, cap);
        return;
    }
    (void)sdk_lookup_packed_ref(gitdir, ref, sha, cap);
}

static void sdk_resolve_git_commit(const char *repo_dir, const char *override,
                                   char *sha, size_t cap)
{
    if (override && override[0] != '\0') {
        sdk_copy_str(sha, cap, override);
        return;
    }
    sdk_copy_str(sha, cap, "unknown");
    char gitdir[SDK_PATH_CAP];
    char head_path[SDK_PATH_CAP];
    char line[512];
    if (!sdk_resolve_gitdir(repo_dir, gitdir, sizeof(gitdir)))
        return;
    if (sdk_path_join(head_path, sizeof(head_path), gitdir, "HEAD") != 0 ||
        !sdk_read_first_line(head_path, line, sizeof(line)))
        return;
    if (strncmp(line, "ref: ", 5) != 0) {
        sdk_copy_str(sha, cap, line);
        return;
    }
    char ref[256];
    sdk_copy_str(ref, sizeof(ref), line + 5);
    sdk_resolve_ref_in_gitdir(gitdir, ref, sha, cap);
}

static bool sdk_valid_commit_token(const char *s)
{
    if (!s || s[0] == '\0')
        return false;
    for (size_t i = 0; s[i] != '\0'; ++i) {
        unsigned char c = (unsigned char)s[i];
        if (!(isalnum(c) || c == '.' || c == '_' || c == '-'))
            return false;
    }
    return true;
}

static int sdk_write_manifest(const char *out_dir, const char *commit_sha)
{
    if (!sdk_valid_commit_token(commit_sha)) {
        fprintf(stderr, "export_game_sdk: invalid commit token: %s\n",
                commit_sha ? commit_sha : "(null)");
        return -1;
    }
    char dst[SDK_PATH_CAP];
    if (sdk_path_join(dst, sizeof(dst), out_dir, "manifest.json") != 0)
        return -1;
    FILE *f = fopen(dst, "wb");
    if (!f) {
        fprintf(stderr, "export_game_sdk: create %s failed: %s\n",
                dst, strerror(errno));
        return -1;
    }
    size_t total_files = g_emitted.count + 1u;
    int rc = fprintf(
        f,
        "{\n"
        "  \"sdk\": \"z23-game-sdk\",\n"
        "  \"schema\": 1,\n"
        "  \"source_commit\": \"%s\",\n"
        "  \"language\": \"c23\",\n"
        "  \"package_count\": %zu,\n"
        "  \"file_count\": %zu,\n"
        "  \"licenses\": [\n"
        "    \"Apache-2.0\",\n"
        "    \"zlib (raylib/RGFW/XDL)\",\n"
        "    \"MIT/X11 (vendored Linux X11 headers)\"\n"
        "  ],\n"
        "  \"examples\": [\n"
        "    \"examples/01_hello_physics.c\",\n"
        "    \"examples/02_software_frame.c\",\n"
        "    \"examples/03_moving_cube_window.c\"\n"
        "  ],\n"
        "  \"packages\": [\n",
        commit_sha, k_package_count, total_files);
    if (rc < 0) {
        fclose(f);
        return -1;
    }
    for (size_t i = 0; i < k_package_count; ++i) {
        if (fprintf(f, "    \"%s\"%s\n", k_packages[i],
                    (i + 1u < k_package_count) ? "," : "") < 0) {
            fclose(f);
            return -1;
        }
    }
    if (fputs("  ]\n}\n", f) == EOF || fclose(f) != 0) {
        fprintf(stderr, "export_game_sdk: write %s failed\n", dst);
        return -1;
    }
    return sdk_record_emitted("manifest.json");
}

static int sdk_tar_write_header(FILE *tar, const char *arc_name, uint64_t size)
{
    unsigned char hdr[512];
    memset(hdr, 0, sizeof(hdr));
    size_t n = strlen(arc_name);
    if (n > 100) {
        fprintf(stderr, "export_game_sdk: tar path exceeds 100 chars: %s\n",
                arc_name);
        return -1;
    }
    if (size > 077777777777ULL) {
        fprintf(stderr, "export_game_sdk: tar entry exceeds ustar size limit: %s\n",
                arc_name);
        return -1;
    }
    memcpy(hdr, arc_name, n);
    memcpy(hdr + 100, "0000644", 7);
    memcpy(hdr + 108, "0000000", 7);
    memcpy(hdr + 116, "0000000", 7);
    snprintf((char *)hdr + 124, 12, "%011llo", (unsigned long long)size);
    memcpy(hdr + 136, "00000000000", 11);
    memset(hdr + 148, ' ', 8);
    hdr[156] = '0';
    memcpy(hdr + 257, "ustar", 6);
    memcpy(hdr + 263, "00", 2);
    unsigned sum = 0;
    for (size_t i = 0; i < sizeof(hdr); ++i)
        sum += hdr[i];
    snprintf((char *)hdr + 148, 8, "%06o", sum);
    hdr[155] = ' ';
    return fwrite(hdr, 1, sizeof(hdr), tar) == sizeof(hdr) ? 0 : -1;
}

static int sdk_tar_copy_bytes(FILE *tar, const char *src, uint64_t size)
{
    FILE *in = fopen(src, "rb");
    if (!in)
        return -1;
    uint64_t remain = size;
    while (remain > 0) {
        size_t chunk = remain > sizeof(g_io_buf) ? sizeof(g_io_buf) : (size_t)remain;
        if (fread(g_io_buf, 1, chunk, in) != chunk ||
            fwrite(g_io_buf, 1, chunk, tar) != chunk) {
            fclose(in);
            return -1;
        }
        remain -= chunk;
    }
    fclose(in);
    size_t pad = (size_t)((512u - (size % 512u)) % 512u);
    if (pad > 0) {
        unsigned char zeros[512];
        memset(zeros, 0, pad);
        if (fwrite(zeros, 1, pad, tar) != pad)
            return -1;
    }
    return 0;
}

static int sdk_tar_append_file(FILE *tar, const char *out_dir, const char *rel)
{
    char src[SDK_PATH_CAP];
    char arc_name[SDK_REL_CAP + 32];
    struct stat st;
    if (sdk_path_join(src, sizeof(src), out_dir, rel) != 0 ||
        stat(src, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < 0)
        return -1;
    int n = snprintf(arc_name, sizeof(arc_name), "z23-game-sdk/%s", rel);
    if (n < 0 || (size_t)n >= sizeof(arc_name))
        return -1;
    uint64_t size = (uint64_t)st.st_size;
    if (sdk_tar_write_header(tar, arc_name, size) != 0)
        return -1;
    return sdk_tar_copy_bytes(tar, src, size);
}

static int sdk_write_tar(const char *tar_path, const char *out_dir)
{
    if (sdk_ensure_parent(tar_path) != 0)
        return -1;
    qsort(g_emitted.paths, g_emitted.count, sizeof(g_emitted.paths[0]),
          sdk_name_cmp);
    FILE *tar = fopen(tar_path, "wb");
    if (!tar) {
        fprintf(stderr, "export_game_sdk: create %s failed: %s\n",
                tar_path, strerror(errno));
        return -1;
    }
    for (size_t i = 0; i < g_emitted.count; ++i) {
        if (sdk_tar_append_file(tar, out_dir, g_emitted.paths[i]) != 0) {
            fprintf(stderr, "export_game_sdk: tar write failed at %s\n",
                    g_emitted.paths[i]);
            fclose(tar);
            return -1;
        }
    }
    unsigned char end_blocks[1024];
    memset(end_blocks, 0, sizeof(end_blocks));
    if (fwrite(end_blocks, 1, sizeof(end_blocks), tar) != sizeof(end_blocks) ||
        fclose(tar) != 0) {
        fprintf(stderr, "export_game_sdk: tar finalize failed for %s\n",
                tar_path);
        return -1;
    }
    return 0;
}

static int sdk_parse_args(int argc, char **argv, struct sdk_cfg *cfg)
{
    cfg->repo_dir = ".";
    cfg->out_dir = "build/z23-game-sdk";
    cfg->tar_path = NULL;
    cfg->commit_override = NULL;
    cfg->force = false;
    for (int i = 1; i < argc; ++i) {
        if (strncmp(argv[i], "--out=", 6) == 0 && argv[i][6] != '\0') {
            cfg->out_dir = argv[i] + 6;
        } else if (strncmp(argv[i], "--repo=", 7) == 0 && argv[i][7] != '\0') {
            cfg->repo_dir = argv[i] + 7;
        } else if (strncmp(argv[i], "--tar=", 6) == 0 && argv[i][6] != '\0') {
            cfg->tar_path = argv[i] + 6;
        } else if (strncmp(argv[i], "--commit=", 9) == 0 && argv[i][9] != '\0') {
            cfg->commit_override = argv[i] + 9;
        } else if (strcmp(argv[i], "--force") == 0) {
            cfg->force = true;
        } else {
            fprintf(stderr,
                    "usage: %s [--out=DIR] [--tar=FILE.tar] [--repo=DIR] "
                    "[--commit=SHA] [--force]\n",
                    argv[0]);
            return 2;
        }
    }
    return 0;
}

static int sdk_emit_generated_files(const char *out_dir, const char *commit_sha)
{
    static const struct {
        const char *rel;
        const char *const *chunks;
    } k_files[] = {
        {"examples/01_hello_physics.c", k_example_01},
        {"examples/02_software_frame.c", k_example_02},
        {"examples/03_moving_cube_window.c", k_example_03},
        {"Makefile", k_sdk_makefile},
        {"README.md", k_sdk_readme},
    };
    for (size_t i = 0; i < sizeof(k_files) / sizeof(k_files[0]); ++i) {
        if (sdk_write_chunks(out_dir, k_files[i].rel, k_files[i].chunks) != 0)
            return -1;
    }
    return sdk_write_manifest(out_dir, commit_sha);
}

int main(int argc, char **argv)
{
    struct sdk_cfg cfg;
    int parse_rc = sdk_parse_args(argc, argv, &cfg);
    if (parse_rc != 0)
        return parse_rc;

    char existing_manifest[SDK_PATH_CAP];
    if (!cfg.force &&
        sdk_path_join(existing_manifest, sizeof(existing_manifest),
                      cfg.out_dir, "manifest.json") == 0 &&
        sdk_path_kind(existing_manifest) == SDK_KIND_REG) {
        fprintf(stderr,
                "export_game_sdk: %s already exists (pass --force to overwrite)\n",
                existing_manifest);
        return 1;
    }
    if (sdk_mkdir_p(cfg.out_dir) != 0)
        return 1;

    char commit_sha[64];
    sdk_resolve_git_commit(cfg.repo_dir, cfg.commit_override,
                           commit_sha, sizeof(commit_sha));

    g_emitted.count = 0;
    if (sdk_export_licenses(cfg.repo_dir, cfg.out_dir) != 0 ||
        sdk_export_packages(cfg.repo_dir, cfg.out_dir) != 0 ||
        sdk_export_vendor(cfg.repo_dir, cfg.out_dir) != 0 ||
        sdk_emit_generated_files(cfg.out_dir, commit_sha) != 0)
        return 1;
    if (cfg.tar_path && sdk_write_tar(cfg.tar_path, cfg.out_dir) != 0)
        return 1;

    printf("export_game_sdk: OK dir=%s files=%zu packages=%zu commit=%s",
           cfg.out_dir, g_emitted.count, k_package_count, commit_sha);
    if (cfg.tar_path)
        printf(" tar=%s", cfg.tar_path);
    putchar('\n');
    return 0;
}
