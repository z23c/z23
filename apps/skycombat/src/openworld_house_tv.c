/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#if defined(_WIN32)
#undef WIN32_LEAN_AND_MEAN
#include <external/fix_win32_compatibility.h>
#endif
#include "sky_combat/openworld_tv.h"
#include "sky_combat/openworld_live_mod.h"
#include "sky_combat/openworld_redshift.h"
#include "sky_combat/openworld_scene.h"
#include "sky_combat/openworld_weather.h"
#include "sky_combat/openworld_snowplow.h"
#include "sky_combat/gpu_runtime.h"
#include "sky_combat/qa_timing.h"
#include <raylib.h>
#include <external/glad.h>
#include <inttypes.h>
#include <math.h>
#include <stdlib.h>
#include <string.h>

static const Color ink={28,36,54,255},brass={255,181,66,255},cream={255,230,187,255};

static struct {
    struct ow_world world;
    struct ow_video video;
    struct ow_weather_rig weather;
    struct sky_gpu_runtime gpu;
    struct sky_qa_timing qa;
    enum ow_weather_preset weather_preset;
    uint8_t rgba[OW_PIXELS*4];
    Texture2D texture;
    float elapsed;
    unsigned frame;
    const char *path;
    const char *capture_dir;
    const char *capture_png;
    const char *snowplow_save;
    const char *live_dir;
    const char *live_module;
    struct ow_live_host live_host;
    struct ow_live_frame_state live_state;
    uint64_t live_tick;
    bool live_enabled;
    int qa_frames;
    bool qa_gpu_report;
    bool snowplow_mode, snowplow_demo;
    bool paused, playing, failed, weather_failed;
} app;

static void broadcast(bool display)
{
    enum ow_status status=ow_feed_read(&app.video,app.rgba,app.world.tv_bounce_rgb);
    if(status==OW_WAIT && app.playing) return;
    app.playing=status==OW_FILE;
    app.failed=status==OW_FAILED;
    if(!app.playing){
        app.video=(struct ow_video){640,360,30,1};
        ow_video_render_fallback_rgba(app.rgba,app.frame++,app.world.tv_bounce_rgb);
    }
    if(!display) return;
    int width=(int)app.video.width,height=(int)app.video.height;
    if(app.texture.width!=width || app.texture.height!=height){
        if(app.texture.id) UnloadTexture(app.texture);
        app.texture=LoadTextureFromImage((Image){app.rgba,width,height,1,PIXELFORMAT_UNCOMPRESSED_R8G8B8A8});
        SetTextureFilter(app.texture,TEXTURE_FILTER_BILINEAR);
    }else UpdateTexture(app.texture,app.rgba);
}

static void tick(float dt,bool display)
{
    if(app.paused) return;
    app.elapsed+=dt;
    float period=(float)app.video.den/app.video.num;
    if(app.elapsed>=period){
        app.elapsed=fmodf(app.elapsed,period);
        broadcast(display);
    }
}

static struct ow_input controls(void)
{
    Vector2 mouse=GetMouseDelta();
    if(IsKeyPressed(KEY_V)) app.paused=!app.paused;
    if(IsKeyPressed(KEY_T)){
        enum ow_weather_preset next=(app.weather.preset+1)%OW_WEATHER_PRESET_COUNT;
        if(!ow_weather_set_preset(&app.weather,next)) app.weather_failed=true;
    }
    return (struct ow_input){
        .forward=IsKeyDown(KEY_W)-IsKeyDown(KEY_S), .right=IsKeyDown(KEY_D)-IsKeyDown(KEY_A),
        .orbit=mouse.x*.003f,.tilt=mouse.y*.003f,.sprint=IsKeyDown(KEY_LEFT_SHIFT),
        .jump=IsKeyPressed(KEY_SPACE),.crouch=IsKeyDown(KEY_C),.wave=IsKeyPressed(KEY_F)};
}

static void step(float dt,struct ow_input input,bool display)
{
    bool live_ran = false;
    if (app.live_enabled) {
        (void)ow_live_host_poll(&app.live_host);
        struct ow_live_frame_state fs = {
            .tick = ++app.live_tick,
            .dt = dt,
            .player_x = app.world.x,
            .player_y = app.world.y,
            .player_z = app.world.z,
            .tint_rgb = {46u, 232u, 132u},
            .speed_scale = 1.0f,
            .snow_boost = 0.0f,
        };
        if (ow_live_host_step(&app.live_host, &fs)) {
            live_ran = true;
            app.live_state = fs;
            input.forward *= fs.speed_scale;
            input.right *= fs.speed_scale;
        }
    }
    ow_world_step(&app.world,input,dt);
    if(!ow_weather_step(&app.weather,dt,app.world.x,app.world.y,app.world.z))
        app.weather_failed=true;
    if (live_ran && app.live_state.snow_boost > 0.0f) {
        float boosted = app.weather.point.snow + app.live_state.snow_boost;
        app.weather.point.snow = boosted > 1.0f ? 1.0f : boosted;
    }
    tick(dt,display);
}

static void hud(const struct ow_world *w)
{
    DrawRectangle(22,22,520,128,Fade(ink,.92f));
    DrawRectangle(22,22,5,128,brass);
    const char *room=w->in_house ?
        TextFormat("LIVING ROOM  /  TV ANGLE %.0f deg",acosf(w->tv_cosine)*RAD2DEG):"OUTSIDE";
    DrawText(room,43,34,22,cream);
    const char *source=app.playing ? TextFormat("FILE: %.35s",GetFileName(app.path)):
        app.failed ? "LIVE CHANNEL  /  VIDEO UNAVAILABLE":"LIVE CHANNEL";
    DrawText(source,43,66,16,brass);
    const char *gpu_line = TextFormat("GPU: %.28s [%s / %s]",
        app.gpu.adapter.device_name,
        sky_gpu_backend_name(app.gpu.backend),
        sky_gpu_quality_name(app.gpu.governor.tier));
    DrawText(gpu_line,43,92,15,SKYBLUE);
    DrawText(TextFormat("WEATHER: %s  WET %.2f  SNOW %.2f",
        ow_weather_preset_name(app.weather.preset),app.weather.point.wetness,
        app.weather.point.snow),43,118,15,cream);
    if (app.live_enabled && app.live_host.active) {
        Color accent = {app.live_state.tint_rgb[0], app.live_state.tint_rgb[1],
                        app.live_state.tint_rgb[2], 255};
        if (accent.r == 0 && accent.g == 0 && accent.b == 0)
            accent = (Color){46, 232, 132, 255};
        DrawRectangle(22, 158, 520, 34, Fade(ink, .92f));
        DrawRectangle(22, 158, 5, 34, accent);
        const char *banner = app.live_state.banner_text[0]
                                 ? app.live_state.banner_text
                                 : "ACTIVE";
        DrawText(TextFormat("LIVE C23 GEN #%" PRIu64 ": %.48s",
                            app.live_host.active_generation, banner),
                 43, 167, 16, (Color){110, 255, 168, 255});
    }
    if(app.paused) DrawText("PAUSED",557,38,20,ink);
    DrawText(TextFormat("%d FPS",GetFPS()),GetScreenWidth()-106,34,20,ink);
    const char *keys="WASD Move | Mouse Orbit | Shift Sprint | Space Jump | C Crouch | F Wave | T Weather | V Pause TV | ESC Quit";
    int x=(GetScreenWidth()-MeasureText(keys,18))/2,y=GetScreenHeight()-54;
    DrawRectangle(x-18,y-12,GetScreenWidth()-2*x+36,44,Fade(ink,.91f));
    DrawText(keys,x,y,18,WHITE);
}

static void draw(const struct ow_world *w)
{
    Camera3D cam={{w->eye_x,w->eye_y,w->eye_z},{w->target_x,w->target_y,w->target_z},
                  {0,1,0},60,CAMERA_PERSPECTIVE};
    uint8_t sky[3];
    ow_weather_sky_rgb(&app.weather,sky);
    BeginDrawing();
    ClearBackground((Color){sky[0],sky[1],sky[2],255});
    BeginMode3D(cam);
    ow_scene_neighborhood(&app.weather);
    ow_scene_house(w);
    ow_scene_shadows_and_sky(w,&app.weather,app.gpu.governor.tier);
    ow_scene_screen(app.texture);
    if(w->arm_length>.55f) ow_scene_man(w);
    ow_scene_precipitation(w,&app.weather);
    EndMode3D();
    ow_scene_fog(w,&app.weather);
    hud(w);
    EndDrawing();
}

static bool emit_qa_reports(void)
{
    struct sky_qa_summary summary;
    char line[4096];
    if (!sky_qa_timing_summarize(&app.qa, &summary)) return false;
    summary.state_digest = ow_world_digest(&app.world);
    if (!sky_qa_summary_format(&summary, line, sizeof(line))) return false;
    puts(line);
    if (!app.qa_gpu_report) return true;

    struct sky_qa_gpu_info gpu;
    sky_qa_gpu_info_populate(&gpu, "OpenGL",
        glGetString ? (const char *)glGetString(GL_VENDOR) : NULL,
        glGetString ? (const char *)glGetString(GL_RENDERER) : NULL,
        glGetString ? (const char *)glGetString(GL_VERSION) : NULL,
        summary.frames);
    if (!sky_qa_gpu_report_format(&gpu, &summary, line, sizeof(line))) return false;
    puts(line);

    char caps_json[1024];
    if (!sky_gpu_runtime_report_json(&app.gpu, caps_json, sizeof(caps_json)))
        return false;
    return printf("GPU_VULKAN_REPORT %s\n", caps_json) > 0;
}

static uint32_t frame_span_us(uint64_t t0, uint64_t t1)
{
    if (t1 < t0) return 0u;
    uint64_t span = t1 - t0;
    return span > UINT32_MAX ? UINT32_MAX : (uint32_t)span;
}

static int run_qa_loop(void)
{
    SetConfigFlags(FLAG_MSAA_4X_HINT);
    InitWindow(960, 540, "Neighborhood QA");
    if (!IsWindowReady()) { ow_feed_stop(); return 1; }
    SetTargetFPS(60);
    if (!sky_gpu_runtime_init(&app.gpu,
            glGetString ? (const char *)glGetString(GL_VENDOR) : NULL,
            glGetString ? (const char *)glGetString(GL_RENDERER) : NULL,
            16667u, app.qa_gpu_report)) {
        ow_feed_stop();
        CloseWindow();
        return 1;
    }
    broadcast(true);
    for (int i = 0; i < app.qa_frames && !WindowShouldClose(); ++i) {
        uint64_t t0 = sky_qa_now_us();
        step(1.0f/60.0f,(struct ow_input){.forward=1.0f},true);
        draw(&app.world);
        uint64_t t1 = sky_qa_now_us();
        sky_gpu_runtime_record_frame(&app.gpu, frame_span_us(t0, t1));
        struct zplaytest_frame tf = {.buttons_mask = 1u};
        sky_qa_timing_record(&app.qa, t0, t1, tf);
    }
    bool ok = emit_qa_reports();
    ow_feed_stop();
    UnloadTexture(app.texture);
    CloseWindow();
    return ok && !app.weather_failed ? 0 : 1;
}

static int play_headless(int frames)
{
    (void)sky_gpu_runtime_init(&app.gpu, NULL, NULL, 16667u, false);
    ow_feed_wait();
    broadcast(false);
    for (int i = 0; i < frames; i++)
        step(1.f / 60, (struct ow_input){.forward = 1}, false);
    const char *src = app.playing ? "file" : app.failed ? "unavailable" : "channel";
    printf("frames=%d source=%s size=%ux%u rgb=%u,%u,%u weather=%s wet=%.2f snow=%.2f wdigest=0x%016" PRIx64,
        frames, src, app.video.width, app.video.height,
        app.world.tv_bounce_rgb[0], app.world.tv_bounce_rgb[1], app.world.tv_bounce_rgb[2],
        ow_weather_preset_name(app.weather.preset), app.weather.point.wetness, app.weather.point.snow,
        ow_weather_digest(&app.weather));
    if (app.live_enabled && app.live_host.active) {
        const char *banner = app.live_state.banner_text[0]
                                 ? app.live_state.banner_text
                                 : "ACTIVE";
        printf(" live_gen=%" PRIu64 " live_banner=%s",
               app.live_host.active_generation, banner);
    }
    putchar('\n');
    ow_live_host_shutdown(&app.live_host);
    ow_feed_stop();
    return (app.path && !app.playing) || app.weather_failed ? 1 : 0;
}

static int play_window(void)
{
    SetConfigFlags(FLAG_MSAA_4X_HINT);
    InitWindow(1280, 720, "Neighborhood");
    if (!IsWindowReady()) {
        ow_live_host_shutdown(&app.live_host);
        ow_feed_stop();
        return 1;
    }
    (void)sky_gpu_runtime_init(&app.gpu,
        glGetString ? (const char *)glGetString(GL_VENDOR) : NULL,
        glGetString ? (const char *)glGetString(GL_RENDERER) : NULL,
        16667u, false);
    DisableCursor();
    SetTargetFPS(60);
    broadcast(true);
    while (!WindowShouldClose()) {
        uint64_t t0 = sky_qa_now_us();
        step(GetFrameTime(), controls(), true);
        draw(&app.world);
        uint64_t t1 = sky_qa_now_us();
        sky_gpu_runtime_record_frame(&app.gpu, frame_span_us(t0, t1));
    }
    ow_live_host_shutdown(&app.live_host);
    ow_feed_stop();
    UnloadTexture(app.texture);
    CloseWindow();
    return app.weather_failed ? 1 : 0;
}

static int play(int frames)
{
    ow_world_init(&app.world);
    if (!ow_weather_init(&app.weather, app.weather_preset)) {
        fputs("weather initialization failed\n", stderr);
        return 1;
    }
    if (app.live_dir) {
        const char *mod = app.live_module ? app.live_module : "openworld_live";
        if (!ow_live_host_init(&app.live_host, app.live_dir, mod)) {
            fputs("live module host initialization failed\n", stderr);
            return 2;
        }
        app.live_enabled = true;
    }
    ow_feed_start(app.path);
    if (frames)
        return play_headless(frames);
    if (app.qa_frames > 0) {
        int rc = run_qa_loop();
        ow_live_host_shutdown(&app.live_host);
        return rc;
    }
    return play_window();
}

static bool parse_strict_positive(const char *s, long hi, int *out)
{
    if (!s || s[0] < '1' || s[0] > '9') return false;
    long n = 0;
    for (size_t i = 0; s[i]; ++i) {
        if (s[i] < '0' || s[i] > '9') return false;
        long d = s[i] - '0';
        if (n > (hi - d) / 10) return false;
        n = n * 10 + d;
    }
    *out = (int)n;
    return true;
}

struct ow_cli_state {
    int headless_frames;
    bool seen_video, seen_headless, seen_qa, seen_weather;
    bool seen_live_dir, seen_live_module;
};

static bool parse_redshift_clip(const char *value, struct rs_launch_opts *opts)
{
    char *next;
    if (*value < '0' || *value > '9') return false;
    long start = strtol(value, &next, 10);
    if (*next != ':') return false;
    value = next + 1;
    if (*value < '0' || *value > '9') return false;
    long end = strtol(value, &next, 10);
    if (*next || start >= end || end > RS_EXT_SECS * RS_RENDER_FPS)
        return false;
    opts->clip_start_frame = (int)start;
    opts->clip_end_frame = (int)end;
    return true;
}

static bool parse_redshift_res(const char *value, struct rs_launch_opts *opts)
{
    if (!strcmp(value, "1080p")) opts->height = 1080;
    else if (!strcmp(value, "1440p")) opts->height = 1440;
    else if (!strcmp(value, "4k")) opts->height = 2160;
    else return false;
    opts->width = opts->height * 16 / 9;
    return true;
}

static bool parse_redshift_shot(const char *value, struct rs_launch_opts *opts)
{
    if ((*value < '0' || *value > '9') && *value != '.') return false;
    char *end;
    float sec = strtof(value, &end);
    if (end == value || *end || sec < 0 || sec > RS_EXT_SECS) return false;
    opts->single_shot_sec = sec;
    return true;
}

static bool parse_redshift_numeric(const char *arg, const char *value, struct rs_launch_opts *opts)
{
    if (!strncmp(arg, "res=", 4)) return parse_redshift_res(value, opts);
    if (!strncmp(arg, "shot=", 5)) return parse_redshift_shot(value, opts);
    if (!strncmp(arg, "clip=", 5)) return parse_redshift_clip(value, opts);
    const struct {
        const char *prefix;
        size_t len;
        int max_val;
        int *field;
    } ints[] = {
        {"duration=", 9, 86400, &opts->duration_secs},
        {"live-reloads=", 13, 100000, &opts->live_bench_reloads},
        {"live-errors=", 12, 10000, &opts->live_bench_errors},
        {"live-soak=", 10, 86400, &opts->live_bench_soak_secs},
        {"mp-port=", 8, 65535, &opts->mp_port},
        {"mp-bots=", 8, 255, &opts->mp_bots},
        {"mp-drones=", 10, 4, &opts->mp_drones},
        {"mp-swarm=", 9, 1000, &opts->mp_swarm_clients},
        {"mp-team=", 8, 2, &opts->mp_team},
    };
    for (size_t i = 0; i < sizeof(ints) / sizeof(ints[0]); ++i) {
        if (!strncmp(arg, ints[i].prefix, ints[i].len)) {
            if (value[0] == '0' && value[1] == '\0') { *ints[i].field = 0; return true; }
            return parse_strict_positive(value, ints[i].max_val, ints[i].field);
        }
    }
    return false;
}

static bool parse_redshift_value(const char *arg, struct rs_launch_opts *opts)
{
    const char *equals = strchr(arg, '=');
    if (!equals || !equals[1]) return false;
    const char *value = equals + 1;
    size_t key_len = (size_t)(equals - arg);
    const struct {
        const char *key;
        const char **field;
    } paths[] = {
        {"assets", &opts->assets_dir},
        {"pilot", &opts->pilot_glb},
        {"out", &opts->out_mp4},
        {"shots", &opts->shots_dir},
        {"report", &opts->report_path},
        {"shot-png", &opts->single_shot_png},
        {"live-source", &opts->live_source},
        {"live-dir", &opts->live_dir},
        {"live-look", &opts->live_look_glsl},
        {"live-assets", &opts->live_assets_dir},
        {"ai-prompt", &opts->ai_prompt},
        {"mp-connect", &opts->mp_connect},
        {"mp-callsign", &opts->mp_callsign},
    };
    for (size_t i = 0; i < sizeof(paths) / sizeof(paths[0]); ++i) {
        if (key_len == strlen(paths[i].key) && !strncmp(arg, paths[i].key, key_len)) {
            if (*paths[i].field) return false;
            *paths[i].field = value;
            return true;
        }
    }
    return parse_redshift_numeric(arg, value, opts);
}

static bool parse_redshift_arg(const char *arg, struct rs_launch_opts *opts)
{
    if (!*arg) { opts->enabled = true; return true; }
    if (*arg != '-') return false;
    if (!strcmp(arg, "-create") || !strcmp(arg, "-live")) {
        opts->live_mode = true;
        return true;
    }
    if (!strcmp(arg, "-gameplay")) {
        opts->gameplay_demo = opts->capture_mode = true;
        return true;
    }
    const struct { const char *flag; bool *field; } flags[] = {
        {"-demo", &opts->demo_mode},
        {"-watch", &opts->watch_mode},
        {"-play", &opts->play_mode},
        {"-mission", &opts->mission_mode},
        {"-learn", &opts->learn_mode},
        {"-live-bench", &opts->live_bench_mode},
        {"-live-visible", &opts->live_bench_visible},
        {"-combined-test", &opts->combined_test_mode},
        {"-gpu-profile", &opts->gpu_profile},
        {"-no-audio", &opts->no_audio},
        {"-capture", &opts->capture_mode},
        {"-benchmark", &opts->benchmark_mode},
        {"-hidden", &opts->hidden_window},
        {"-mp-host", &opts->mp_host_mode},
        {"-skywar", &opts->mp_skywar_mode},
        {"-skywar-movie", &opts->mp_showcase_movie},
        {"-mp-converge", &opts->mp_converge},
        {"-mp-reconnect", &opts->mp_reconnect_test},
    };
    for (size_t i = 0; i < sizeof(flags) / sizeof(flags[0]); ++i) {
        if (!strcmp(arg, flags[i].flag)) {
            *flags[i].field = true;
            return true;
        }
    }
    return parse_redshift_value(arg + 1, opts);
}

static bool parse_snowplow_arg(const char *arg)
{
    if (!strcmp(arg, "--snowplow")) {
        if (app.snowplow_mode) return false;
        app.snowplow_mode = true;
        return true;
    }
    if (!strcmp(arg, "--snowplow-demo")) {
        if (app.snowplow_mode || app.snowplow_demo) return false;
        app.snowplow_mode = true;
        app.snowplow_demo = true;
        return true;
    }
    if (!strncmp(arg, "--capture-dir=", 14)) {
        if (app.capture_dir || !arg[14]) return false;
        app.capture_dir = arg + 14;
        return true;
    }
    if (!strncmp(arg, "--capture-png=", 14)) {
        if (app.capture_png || !arg[14]) return false;
        app.capture_png = arg + 14;
        return true;
    }
    if (!strncmp(arg, "--snowplow-save=", 16)) {
        if (app.snowplow_save || !arg[16]) return false;
        app.snowplow_save = arg + 16;
        return true;
    }
    return false;
}

static bool parse_cli_live_arg(const char *arg, struct ow_cli_state *st)
{
    if (!strncmp(arg, "--live-module-dir=", 18)) {
        if (st->seen_live_dir || !arg[18]) return false;
        st->seen_live_dir = true;
        app.live_dir = arg + 18;
        return true;
    }
    if (!strncmp(arg, "--live-module=", 14)) {
        if (st->seen_live_module || !arg[14]) return false;
        st->seen_live_module = true;
        app.live_module = arg + 14;
        return true;
    }
    return false;
}

static bool parse_cli_arg(int argc, char **argv, int *idx, struct ow_cli_state *st)
{
    const char *arg = argv[*idx];
    if (parse_snowplow_arg(arg)) return true;
    if (!strcmp(arg, "--video")) {
        if (st->seen_video || *idx + 1 >= argc) return false;
        st->seen_video = true;
        app.path = argv[++(*idx)];
        return true;
    }
    if (!strcmp(arg, "--headless-frames")) {
        if (st->seen_headless || *idx + 1 >= argc) return false;
        st->seen_headless = true;
        return parse_strict_positive(argv[++(*idx)], 1000000, &st->headless_frames);
    }
    if (!strncmp(arg, "--qa-frames=", 12)) {
        if (st->seen_qa) return false;
        st->seen_qa = true;
        return parse_strict_positive(arg + 12, SKY_COMBAT_QA_FRAMES_MAX, &app.qa_frames);
    }
    if (!strncmp(arg, "--weather=", 10)) {
        if (st->seen_weather) return false;
        st->seen_weather = true;
        return ow_weather_preset_parse(arg + 10, &app.weather_preset);
    }
    if (!strcmp(arg, "--qa-gpu-report")) {
        if (app.qa_gpu_report) return false;
        app.qa_gpu_report = true;
        return true;
    }
    return parse_cli_live_arg(arg, st);
}

static bool validate_cli_modes(const struct ow_cli_state *st)
{
    if (app.qa_gpu_report && !st->seen_qa) return false;
    if (app.snowplow_mode && (st->seen_headless || st->seen_qa || st->seen_live_dir))
        return false;
    if (!app.snowplow_mode && (app.capture_dir || app.capture_png || app.snowplow_save))
        return false;
    if (st->seen_live_module && !st->seen_live_dir) return false;
    return !(st->seen_headless && st->seen_qa);
}

static void redshift_defaults(struct rs_launch_opts *opts)
{
    if (opts->duration_secs == 0)
        opts->duration_secs = opts->gameplay_demo ? RS_GAMEPLAY_SECS : RS_STD_SECS;
    if (opts->capture_mode && !opts->out_mp4)
        opts->out_mp4 = opts->gameplay_demo ? "redshift-gameplay.mp4" : "redshift.mp4";
}

static bool has_redshift_mp_mode(const struct rs_launch_opts *opts)
{
    return opts->mp_host_mode || opts->mp_skywar_mode || opts->mp_showcase_movie ||
           opts->mp_swarm_clients > 0 || (opts->mp_connect && opts->mp_connect[0]);
}

static bool has_redshift_mode(const struct rs_launch_opts *opts)
{
    return opts->enabled || opts->demo_mode || opts->capture_mode ||
           opts->benchmark_mode || opts->live_mode || opts->live_bench_mode ||
           opts->combined_test_mode || opts->watch_mode || opts->play_mode ||
           opts->mission_mode || opts->learn_mode || has_redshift_mp_mode(opts);
}

static bool validate_redshift_opts(struct rs_launch_opts *opts)
{
    opts->enabled = has_redshift_mode(opts);
    if (!opts->enabled) {
        fputs("Redshift options need a Redshift mode\n", stderr);
        return false;
    }
    int active_modes = opts->capture_mode + opts->benchmark_mode +
                       opts->live_bench_mode + opts->combined_test_mode +
                       opts->mp_host_mode + opts->mp_showcase_movie +
                       (opts->mp_swarm_clients > 0) +
                       (opts->single_shot_sec >= 0);
    if (active_modes > 1) {
        fputs("choose one of Redshift capture, benchmark, or single shot\n", stderr);
        return false;
    }
    bool bad_range = (opts->single_shot_png && opts->single_shot_sec < 0) ||
                     opts->single_shot_sec > opts->duration_secs ||
                     ((opts->capture_mode || opts->mp_showcase_movie) &&
                      opts->duration_secs > RS_EXT_SECS) ||
                     (opts->clip_start_frame >= 0 && !opts->capture_mode) ||
                     opts->clip_end_frame > opts->duration_secs * RS_RENDER_FPS;
    if (bad_range) {
        fputs("invalid Redshift shot or capture range\n", stderr);
        return false;
    }
    return true;
}

static bool parse_cli(int argc, char **argv, int *headless_frames,
                      struct rs_launch_opts *redshift)
{
    struct ow_cli_state st = {0};
    bool seen_redshift = false;
    bool seen_legacy = false;
    const char prefix[] = "--redshift";
    for (int i = 1; i < argc; ++i) {
        if (!strncmp(argv[i], prefix, sizeof(prefix) - 1)) {
            seen_redshift = true;
            if (!parse_redshift_arg(argv[i] + sizeof(prefix) - 1, redshift)) {
                fprintf(stderr, "invalid Redshift argument %s\n", argv[i]);
                return false;
            }
        } else {
            seen_legacy = true;
            if (!parse_cli_arg(argc, argv, &i, &st)) return false;
        }
    }
    if (seen_redshift) {
        if (seen_legacy) {
            fputs("Redshift needs a separate invocation from other OpenWorld modes\n", stderr);
            return false;
        }
        redshift_defaults(redshift);
        return validate_redshift_opts(redshift);
    }
#ifdef Z23_REDSHIFT_STANDALONE_DEFAULT
    if (!seen_legacy && argc == 1) {
        redshift->enabled = true;
        redshift_defaults(redshift);
        return validate_redshift_opts(redshift);
    }
#endif
    *headless_frames = st.headless_frames;
    return validate_cli_modes(&st);
}

int main(int argc,char **argv)
{
    sky_qa_timing_begin(&app.qa, sky_qa_now_us());
    int frames = 0;
    struct rs_launch_opts redshift = {
        .width = 1920,
        .height = 1080,
        .single_shot_sec = -1,
        .clip_start_frame = -1,
        .clip_end_frame = -1,
    };
    if (!parse_cli(argc, argv, &frames, &redshift)) return 2;
    if (redshift.enabled) return rs_run_app(&redshift);
    if (app.snowplow_mode) {
        return sp_run_app(app.snowplow_demo, app.capture_dir,
                          app.capture_png, app.snowplow_save);
    }
    return play(frames);
}
