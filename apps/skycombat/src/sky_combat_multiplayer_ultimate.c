/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * purpose: five-player split-screen game with checked bounded QA launches.
 */

/* GCC uses the build's -ffp-contract=off; Clang also enforces it here. */
#if defined(__clang__)
#pragma STDC FP_CONTRACT OFF
#endif

#if defined(_WIN32)
#undef WIN32_LEAN_AND_MEAN
#include <external/fix_win32_compatibility.h>
#endif
#include <raylib.h>
#include <raymath.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <math.h>
#include <errno.h>
#include <limits.h>
#include <fcntl.h>
#include <sys/stat.h>
#if defined(_WIN32)
#include <direct.h>
#include <io.h>
#else
#include <sys/file.h>
#include <unistd.h>
#endif
#include <rlgl.h>
#include <external/glad.h>

#include "sky_combat/models/aircraft_manager.h"
#include "sky_combat/models/match_rules.h"
#include "sky_combat/models/powerups.h"
#include "sky_combat/models/cyberpunk_world.h"
#include "sky_combat/models/weapons.h"
#include "sky_combat/models/enemies.h"
#include "sky_combat/controllers/input_mvc_fast.h"
#include "sky_combat/views/combat_effects.h"
#include "sky_combat/views/firewall.h"
#include "sky_combat/qa_frames.h"
#include "sky_combat/qa_timing.h"
#include "sky_combat/agent_session.h"
#include "sky_combat/game_runtime.h"
#include "sky_combat/fly_flight_step.h"
#include "sky_combat/render_pacing.h"

#include "../part/expr_use.h"

#define SCREEN_WIDTH 1280
#define SCREEN_HEIGHT 720
#define TARGET_FPS 60

/* Forward declarations */
static void render_powerup_ultimate(const powerup_t* powerup, 
                                  effects_manager_t* effects, float game_time);
void camera_update_responsive(Camera3D* camera, Vector3 target, float yaw, 
                            float distance, float height, float dt);

/* Game state */
typedef enum {
    GAME_FLOW_START,
    GAME_FLOW_PLAYING,
    GAME_FLOW_ENDED
} game_flow_t;

typedef struct {
    /* Core systems */
    aircraft_manager_t* aircraft_mgr;
    powerup_manager_t* powerup_mgr;
    match_state_t* match;
    cyberpunk_world_t* world;
    input_mvc_fast_t* input_system;
    effects_manager_t* effects;
    weapons_system_t* weapons;
    struct fly_flight flight;
    
    /* Camera with smooth following */
    Camera3D camera;
    float camera_yaw;
    float camera_distance;
    
    /* Local player */
    int local_player_id;
    float boost_timer;
    float damage_flash;
    
    /* Visual settings */
    float speed_lines_intensity;
    bool motion_blur_enabled;

    /* --capture run: fixed time step and a chase view centred on the player */
    bool capture_view;
    bool fixed_step;

    game_flow_t flow;
    int best_score;
    bool score_save_failed;
    bool action_latched;
    bool agent_mode;
    bool qa_mode, gpu_report;
    struct zplaytest_frame qa_input;
    bool paced;
    bool paced_action_pending;
    bool paced_fire_pending;
    bool paced_controller_boost_pending;
    bool boost_down;
    bool paced_boost_pending;
    bool metrics_enabled;
    double metric_previous;
    double metric_start;
    float metric_work_ms;
} multiplayer_game_t;
static void render_match_flow(const multiplayer_game_t *game);

/* Draw speed lines effect */
static void draw_speed_effects(multiplayer_game_t* game) {
    if (game->speed_lines_intensity <= 0) return;
    
    int line_count = (int)(game->speed_lines_intensity * 30);
    Vector2 center = {GetScreenWidth() / 2.0f, GetScreenHeight() / 2.0f};
    
    for (int i = 0; i < line_count; i++) {
        float angle = (float)i / line_count * 360.0f;
        float length = (float)sky_game_visual_sample(SKY_VISUAL_SPEED, (uint32_t)i * 2u, 100, 300) * game->speed_lines_intensity;
        float offset = (float)sky_game_visual_sample(SKY_VISUAL_SPEED, (uint32_t)i * 2u + 1u, 50, 150);
        
        Vector2 start = {
            center.x + cosf(angle * DEG2RAD) * offset,
            center.y + sinf(angle * DEG2RAD) * offset
        };
        Vector2 end = {
            center.x + cosf(angle * DEG2RAD) * (offset + length),
            center.y + sinf(angle * DEG2RAD) * (offset + length)
        };
        
        Color color = Fade(WHITE, 0.3f * game->speed_lines_intensity);
        DrawLineEx(start, end, 2.0f, color);
    }
}


/* Effects are created only by simulation ticks, never by observe/capture. */
static void update_damage_smoke(multiplayer_game_t *game)
{
    for (int i = 0; i < game->aircraft_mgr->aircraft_count; i++) {
        const managed_aircraft_t *aircraft = &game->aircraft_mgr->aircraft[i];
        if (aircraft->aircraft && aircraft->health < aircraft->max_health * 0.5f &&
            GetRandomValue(0, 100) < 10) {
            Vector3 smoke_pos = aircraft->aircraft->position;
            smoke_pos.y += 1.0f;
            effects_spawn_explosion(game->effects, smoke_pos, 0.5f, DARKGRAY);
        }
    }
}

/* Render power-up with effects */
static void render_powerup_ultimate(const powerup_t* powerup,[[maybe_unused]] effects_manager_t* effects, float game_time) {
    if (!powerup->active) return;
    
    /* Floating animation */
    float bob = sinf(game_time * 2.0f) * 2.0f;
    Vector3 pos = powerup->position;
    pos.y += bob;
    
    /* Rotating cube with glow */
    rlPushMatrix();
    rlTranslatef(pos.x, pos.y, pos.z);
    rlRotatef(game_time * 100, 0, 1, 0);
    rlRotatef(game_time * 70, 1, 0, 0);
    
    DrawCube((Vector3){0, 0, 0}, 3.0f, 3.0f, 3.0f, powerup->color);
    DrawCubeWires((Vector3){0, 0, 0}, 3.5f, 3.5f, 3.5f, WHITE);
    
    rlPopMatrix();
    
    /* Glow effect */
    DrawSphere(pos, 4.0f + sinf(game_time * 3) * 0.5f, Fade(powerup->color, 0.3f));
    
    /* Particle ring */
    for (int i = 0; i < 8; i++) {
        float angle = (i / 8.0f) * PI * 2 + game_time;
        Vector3 particle_pos = {
            pos.x + cosf(angle) * 5,
            pos.y,
            pos.z + sinf(angle) * 5
        };
        DrawSphere(particle_pos, 0.5f, Fade(powerup->color, 0.8f));
    }
}

static void render_host_debug(multiplayer_game_t *game) {
    /* FPS and debug */
    DrawFPS(10, 10);

    /* Debug controls - show stick values */
    if (game->input_system->model.connected) {
        char debug[256];
        snprintf(debug, sizeof(debug), "LX: %.2f LY: %.2f", 
                game->input_system->model.normalized.move_x,
                game->input_system->model.normalized.move_y);
        DrawText(debug, 10, 40, 16, LIME);
    }

}

/* Advanced HUD */
static void render_hud_ultimate(void *context) {
    multiplayer_game_t *game=context;
    const managed_aircraft_t* player = aircraft_manager_get(game->aircraft_mgr, game->local_player_id);
    if (!player) return;
    
    render_host_debug(game);

    firewall_scores(game->match);
    if (player->aircraft) firewall_telemetry(player, game->boost_timer, game->damage_flash);

    if (game->input_system->model.connected) {
        DrawText("ASTRO C40 CONNECTED", 10, GetScreenHeight() - 30, 16, GREEN);
    } else {
        DrawText("KEYBOARD MODE", 10, GetScreenHeight() - 30, 16, GRAY);
    }
}

static void render_game_hud(const struct sky_expr_hud *hud,const struct sky_expr_notice *notice,multiplayer_game_t *game)
{
    if(sky_expr_custom_selected(hud))render_host_debug(game);
    sky_expr_render(hud,render_hud_ultimate,game);
    sky_expr_notice_render(notice,hud);
}

/* Update camera with smooth following */
static void update_camera_ultimate(multiplayer_game_t* game, float dt) {
    const managed_aircraft_t* player = aircraft_manager_get(game->aircraft_mgr, game->local_player_id);
    if (!player || !player->aircraft) return;
    
    /* Dynamic camera distance based on speed */
    float cam_distance = 35.0f + player->aircraft->speed * 0.1f;
    float cam_height = 15.0f;
    
    /* Use the same camera update as ultimate */
    camera_update_responsive(&game->camera, player->aircraft->position,
                           player->aircraft->yaw + game->camera_yaw,
                           cam_distance, cam_height, dt);
    if (game->capture_view) {
        /* A step of 0.2 s makes the camera's own smoothing (5 per second) land
         * exactly on its chase spot; then frame the aircraft, not the point
         * ahead of it, so the player sits at the centre of the image. */
        camera_update_responsive(&game->camera, player->aircraft->position,
                               player->aircraft->yaw + game->camera_yaw,
                               cam_distance, cam_height, 0.2f);
        game->camera.target = player->aircraft->position;
    }
}

static void destroy_game_systems(multiplayer_game_t *game) {
    if (game->match && game->match->match_started && !game->match->match_ended)
        (void)match_state_finish(game->match);
    input_mvc_fast_destroy(game->input_system);
    cyberpunk_world_destroy(game->world);
    match_state_destroy(game->match);
    powerup_manager_destroy(game->powerup_mgr);
    aircraft_manager_destroy(game->aircraft_mgr);
    effects_destroy(game->effects);
    weapons_destroy(game->weapons);
}

static void report_game_input(const multiplayer_game_t *game)
{
    printf("Sky Combat Multiplayer Ultimate\n");
    printf("Joystick: %s\n", game->input_system->model.connected ? "CONNECTED" : "Keyboard Mode");
    if (game->input_system->model.is_astro_c40)printf("ASTRO C40 TR Controller detected!\n");
}

static bool score_directory(const char *path)
{
    struct stat st;
#if defined(_WIN32)
    if (_mkdir(path) != 0 && errno != EEXIST) return false;
#else
    if (mkdir(path, 0700) != 0 && errno != EEXIST) return false;
#endif
    return stat(path, &st) == 0 && S_ISDIR(st.st_mode);
}

static bool score_directories(char *path)
{
    for (char *at = path + 1; *at; ++at) {
        if (*at != '/') continue;
        *at = 0;
        bool ok = at[-1] == ':' || score_directory(path);
        *at = '/';
        if (!ok) return false;
    }
    return score_directory(path);
}

static bool score_join(char *out, size_t cap, const char *left, const char *right)
{
    int n = snprintf(out, cap, "%s%s", left, right);
    return n > 0 && (size_t)n < cap;
}

static bool score_root(char *dir, size_t cap)
{
    const char *state = getenv("XDG_STATE_HOME");
    if (state && state[0]) return score_join(dir, cap, state, "/z23");
#if defined(_WIN32)
    const char *home = getenv("APPDATA");
    if (!home || !home[0]) home = getenv("USERPROFILE");
    const char *suffix = "";
#else
    const char *home = getenv("HOME");
    const char *suffix = "/.local/state";
#endif
    if (!home || !home[0]) return false;
    char root[512];
    return score_join(root, sizeof(root), home, suffix) &&
        score_join(dir, cap, root, "/z23");
}

static bool score_store_path(char *out, size_t cap, bool create)
{
    char dir[512];
    if (!score_root(dir, sizeof(dir))) return false;
    if (create && !score_directories(dir)) return false;
    if (!score_join(out, cap, dir, "/skycombat")) return false;
    if (create && !score_directory(out)) return false;
    size_t used = strlen(out);
    if (used >= cap) return false;
    int n = snprintf(out + used, cap - used, "/best-score");
    return n > 0 && (size_t)n < cap - used;
}

static bool score_store_suffix(const char *suffix)
{
    if (*suffix == '\r') suffix++;
    if (*suffix == '\n') suffix++;
    return *suffix == '\0';
}

static int score_store_parse(const char *line)
{
    if (strncmp(line, "v1 ", 3) != 0) return 0;
    const char *digits = line + 3;
    if (*digits < '0' || *digits > '9') return 0;
    char *end = NULL;
    errno = 0;
    long score = strtol(digits, &end, 10);
    if (errno == ERANGE || score < 0 || score > INT_MAX || score > 1000000)
        return 0;
    return score_store_suffix(end) ? (int)score : 0;
}

static int score_store_load(void)
{
    char path[512], line[64];
    if (!score_store_path(path, sizeof(path), false)) return 0;
    FILE *file = fopen(path, "rb");
    if (!file) return 0;
    size_t size = fread(line, 1, sizeof(line), file);
    bool ok = !ferror(file) && size < sizeof(line);
    if (fclose(file) != 0) ok = false;
    if (!ok || memchr(line, '\0', size) != NULL) return 0;
    line[size] = '\0';
    return score_store_parse(line);
}

static int score_lock(const char *path)
{
    char lock[520];
    int n = snprintf(lock, sizeof(lock), "%s.lock", path);
    if (n <= 0 || (size_t)n >= sizeof(lock)) return -1;
#if defined(_WIN32)
    int fd = _open(lock, _O_CREAT | _O_WRONLY | _O_BINARY, 0600);
    OVERLAPPED overlap = {0};
    if (fd >= 0 && !LockFileEx((HANDLE)_get_osfhandle(fd),
                               LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY,
                               0, MAXDWORD, 0, &overlap)) {
        _close(fd);
        return -1;
    }
    return fd;
#else
    int fd = open(lock, O_CREAT | O_WRONLY, 0600);
    if (fd >= 0 && flock(fd, LOCK_EX | LOCK_NB) != 0) {
        close(fd);
        return -1;
    }
    return fd;
#endif
}

static void score_unlock(int fd, const char *path)
{
    (void)path;
#if defined(_WIN32)
    OVERLAPPED overlap = {0};
    (void)UnlockFileEx((HANDLE)_get_osfhandle(fd), 0, MAXDWORD, 0, &overlap);
    (void)_close(fd);
#else
    (void)flock(fd, LOCK_UN);
    (void)close(fd);
#endif
}

static bool score_store_save(int score)
{
    char path[512], temp[520];
    if (score < 0 || score > 1000000 ||
        !score_store_path(path, sizeof(path), true)) return false;
    int lock = score_lock(path);
    if (lock < 0) return false;
    if (score_store_load() >= score) {
        score_unlock(lock, path);
        return true;
    }
    int n = snprintf(temp, sizeof(temp), "%s.tmp", path);
    if (n <= 0 || (size_t)n >= sizeof(temp)) {
        score_unlock(lock, path);
        return false;
    }
    FILE *file = fopen(temp, "wb");
    bool ok = file && fprintf(file, "v1 %d\n", score) > 0;
    if (file && fclose(file) != 0) ok = false;
#if defined(_WIN32)
    ok = ok && MoveFileExA(temp, path, MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH) != 0;
#else
    ok = ok && rename(temp, path) == 0;
#endif
    if (!ok && file) (void)remove(temp);
    score_unlock(lock, path);
    return ok;
}

static void update_part_hud(const struct sky_expr_option *option,multiplayer_game_t *game,struct sky_expr_hud *hud,bool reload,struct sky_expr_notice *notice)
{
    const managed_aircraft_t *player=aircraft_manager_get(game->aircraft_mgr,game->local_player_id);
    double fields[XF_COUNT]={0};
    fields[XF_SCREEN_W]=GetScreenWidth();fields[XF_SCREEN_H]=GetScreenHeight();
    fields[XF_ELAPSED_SECONDS]=floor((double)game->match->elapsed_time);
    fields[XF_TEAM_COUNT]=game->match->rules.team_count;
    for(unsigned i=0;i<4;i++)fields[XF_SCORE_0+i]=game->match->team_scores[i];
    fields[XF_SCORE_LIMIT]=game->match->rules.score_limit;
    if(player) {
        fields[XF_HEALTH_MILLI]=floor((double)player->health*1000.0);
        fields[XF_MAX_HEALTH_MILLI]=floor((double)player->max_health*1000.0);
        fields[XF_SHIELD]=player->powerup_effects.shield_active;
        if(player->weapons)fields[XF_WEAPON_INDEX]=player->weapons->current_weapon;
    }
    fields[XF_BOOST_MS]=floor((double)game->boost_timer*1000.0);
    fields[XF_CONNECTED]=game->input_system->model.connected;
    fields[XF_FLASH]=game->damage_flash>0;
    if(reload)sky_expr_notice_set(notice,sky_expr_reload(option,fields,hud));else sky_expr_start(option,fields,hud);
}

static void poll_part_hud(const struct sky_expr_option *option,multiplayer_game_t *game,struct sky_expr_hud *hud,struct sky_expr_notice *notice,float dt)
{
    sky_expr_notice_tick(notice,dt);
    if(option->pin_path && IsKeyPressed(KEY_F6))update_part_hud(option,game,hud,true,notice);
    if(IsKeyPressed(KEY_F7))sky_expr_toggle(hud);
}

struct game_option_input {
    char *hud_argv[3];
    int hud_argc;
    unsigned frames;
    bool seen_frames, agent, resident_agent, seen_seed, render_120, gpu_report;
    const char *capture_path;
    const char *nonce;
    uint32_t seed;
};

static bool parse_game_seed(const char *number, uint32_t *seed)
{
    if (!number[0] || (number[0] == '0' && number[1])) return false;
    uint32_t candidate = 0;
    for (size_t k = 0; number[k]; k++) {
        if (number[k] < '0' || number[k] > '9') return false;
        unsigned digit = (unsigned)(number[k] - '0');
        if (candidate > (UINT32_MAX - digit) / 10u) return false;
        candidate = candidate * 10u + digit;
    }
    *seed = candidate;
    return true;
}

static bool parse_game_transport(int argc, char **argv, int *index,
                                 struct game_option_input *input, bool *matched)
{
    const char *argument = argv[*index];
    *matched = true;
    if (strcmp(argument, "--agent-stdio") == 0) {
        if (input->agent) return false;
        input->agent = true;
    } else if (strcmp(argument, "--agent") == 0) {
        if (input->agent) return false;
        input->resident_agent = input->agent = true;
    } else if (strcmp(argument, "--resident") == 0) {
        if (input->nonce || *index + 1 == argc ||
            !sky_resident_nonce_valid(argv[*index + 1])) return false;
        input->nonce = argv[++*index];
    } else *matched = false;
    return true;
}

/* --capture=PATH: one non-empty path; it needs --qa-frames, checked later. */
static bool parse_game_capture(const char *argument, struct game_option_input *input)
{
    if (input->capture_path || !argument[10]) return false;
    input->capture_path = argument + 10;
    return true;
}

static bool parse_game_render(const char *argument, struct game_option_input *input)
{
    if (input->render_120 || strcmp(argument, "--render-fps=120") != 0) return false;
    input->render_120 = true;
    return true;
}

static bool parse_game_frames(char **argv, int index, struct game_option_input *input)
{
    char *qa_argv[2] = {argv[0], argv[index]};
    if (input->seen_frames || !sky_combat_qa_frames_parse(2, qa_argv, &input->frames))
        return false;
    input->seen_frames = true;
    return true;
}

static bool parse_game_argument(int argc, char **argv, int *index,
                                struct game_option_input *input)
{
    const char *argument = argv[*index];
    if (!argument) return false;
    if (strncmp(argument, "--render-fps=", 13) == 0) {
        return parse_game_render(argument, input);
    } else if (strncmp(argument, "--capture=", 10) == 0) {
        if (!parse_game_capture(argument, input)) return false;
    } else if (strncmp(argument, "--qa-frames=", 12) == 0) {
        return parse_game_frames(argv, *index, input);
    } else if (strcmp(argument, "--qa-gpu-report") == 0) {
        if (input->gpu_report) return false;
        input->gpu_report = true;
    } else if (strncmp(argument, "--seed=", 7) == 0) {
        if (input->seen_seed || !parse_game_seed(argument + 7, &input->seed)) return false;
        input->seen_seed = true;
    } else {
        bool matched;
        if (!parse_game_transport(argc, argv, index, input, &matched)) return false;
        if (!matched) {
            if (input->hud_argc == 3) return false;
            input->hud_argv[input->hud_argc++] = argv[*index];
        }
    }
    return true;
}

static bool game_options_compatible(const struct game_option_input *input)
{
    if (input->agent && input->seen_frames) return false;
    if (input->render_120 && (input->agent || input->seen_frames)) return false;
    if ((input->capture_path || input->gpu_report) && !input->seen_frames) return false;
    return input->resident_agent == (input->nonce != NULL) &&
        !(input->seen_seed && !input->agent && !input->seen_frames);
}

/* Compose strict option contracts without opening a window on refusal.
 * Caller outputs change only after every option has been accepted. */
static bool parse_game_options(int argc, char **argv,
                               struct sky_expr_option *option, unsigned *frames,
                               bool *agent_mode, const char **nonce, uint32_t *seed,
                               const char **capture_path, bool *render_120, bool *gpu_report)
{
    struct game_option_input input = {.hud_argv = {argv[0]}, .hud_argc = 1, .seed = 1};
    for (int i = 1; i < argc; ++i)
        if (!parse_game_argument(argc, argv, &i, &input)) return false;
    struct sky_expr_option candidate;
    if (!game_options_compatible(&input)) return false;
    if (!sky_expr_option_parse(input.hud_argc, input.hud_argv, &candidate)) return false;
    *option = candidate;
    *frames = input.frames;
    *agent_mode = input.agent;
    *nonce = input.nonce;
    *seed = input.seed;
    *capture_path = input.capture_path;
    *render_120 = input.render_120;
    *gpu_report = input.gpu_report;
    return true;
}

/* Agent modes keep stdout for protocol replies: raylib's default trace log
 * writes to stdout, so route it to stderr explicitly instead of relying only
 * on the descriptor redirect. */
static void agent_trace_to_stderr(int level, const char *format, va_list args)
{
    const char *name = level == LOG_ERROR ? "ERROR" : level == LOG_WARNING ? "WARNING" :
        level == LOG_DEBUG ? "DEBUG" : level == LOG_TRACE ? "TRACE" : "INFO";
    fprintf(stderr, "Sky Combat raylib [%s] ", name);
    vfprintf(stderr, format, args);
    fputc('\n', stderr);
}

/* Write the captured PNG to PATH through a temp file in the same directory,
 * then rename, so a failure never leaves a partial PATH behind. */
static bool game_capture_save(const char *path, const struct sky_agent_capture *shot)
{
    if (!shot->png || shot->size == 0) {
        fprintf(stderr, "Sky Combat: no frame captured for %s (%s)\n", path,
                shot->error ? shot->error : "NO_FRAME");
        return false;
    }
    size_t length = strlen(path);
    char *temp = malloc(length + 5);
    if (!temp) {
        fprintf(stderr, "Sky Combat: out of memory writing %s\n", path);
        return false;
    }
    memcpy(temp, path, length);
    memcpy(temp + length, ".tmp", 5);
    FILE *file = fopen(temp, "wb");
    bool ok = file && fwrite(shot->png, 1, shot->size, file) == shot->size;
    if (file && fclose(file) != 0) ok = false;
#if defined(_WIN32)
    if (ok) (void)remove(path); /* Windows rename does not replace */
#endif
    ok = ok && rename(temp, path) == 0;
    if (!ok) {
        fprintf(stderr, "Sky Combat: cannot write %s\n", path);
        if (file) (void)remove(temp);
    } else {
        printf("Sky Combat: captured %s (%zu bytes)\n", path, shot->size);
        if (shot->probe_ok)
            printf("Sky Combat: player colour %u,%u,%u at %d,%d\n", shot->probe_rgb[0],
                   shot->probe_rgb[1], shot->probe_rgb[2], shot->probe_out_x, shot->probe_out_y);
        else puts("Sky Combat: player colour unavailable (aircraft not on screen)");
    }
    free(temp);
    return ok;
}

static bool open_game_window(bool agent, unsigned qa_frames, bool render_120)
{
    sky_game_runtime_bound_sw_threads();
    SetConfigFlags(FLAG_WINDOW_RESIZABLE | FLAG_MSAA_4X_HINT | (render_120 ? 0 : FLAG_VSYNC_HINT));
    InitWindow((agent || qa_frames) ? 960 : SCREEN_WIDTH,
               (agent || qa_frames) ? 540 : SCREEN_HEIGHT,
               SKY_FIREWALL_TITLE);
    if (!IsWindowReady()) {
        fprintf(stderr, "Sky Combat: window initialization failed\n");
        return false;
    }
    SetTargetFPS(render_120 ? 120 : TARGET_FPS);
    return true;
}

static void configure_game_clock(bool agent, uint32_t seed, unsigned qa_frames)
{
    sky_game_runtime_begin(agent, seed);
    if (qa_frames) sky_game_runtime_fix_step();
    else sky_game_runtime_enable_ticks();
}

/* Keep admission and completion checks separate from the gameplay loop. */
static int prepare_game_window(int argc, char **argv, unsigned *qa_frames,
                               struct sky_expr_option *option, bool *agent_mode,
                               struct sky_agent_session *session,
                               const char **capture_path, bool *render_120, bool *gpu_report, uint32_t *seed)
{
    const char *nonce = NULL;
    if (!parse_game_options(argc, argv, option, qa_frames, agent_mode, &nonce, seed,
                            capture_path, render_120, gpu_report)) {
        fprintf(stderr, "Usage: z23-skycombat [--agent-stdio | --resident <64 lower hex nonce> --agent | --qa-frames=1..%u [--qa-gpu-report] [--capture=PATH, needs --qa-frames]] [--render-fps=120 (interactive only)] [--seed=UINT32, default 1; agent or --qa-frames only] [--hud-part=<64 hex SHA-256>:<file> [--hud-pin-file=<file>]]\n",
                SKY_COMBAT_QA_FRAMES_MAX);
        return 2;
    }
#if defined(_WIN32)
    if (nonce) {
        fputs("Sky Combat: RESIDENT_UNSUPPORTED_WINDOWS; use --agent-stdio\n", stderr);
        return 2;
    }
#endif
    if (!sky_game_raise_open()) {
        fputs("Sky Combat: SIGUSR1 handler initialization failed\n", stderr);
        return 1;
    }
    if (*agent_mode && !(nonce ? sky_agent_open_resident(session, nonce) : sky_agent_open(session))) {
        fputs("Sky Combat: agent transport initialization failed\n", stderr);
        return 1;
    }
    if (*agent_mode) SetTraceLogCallback(agent_trace_to_stderr);
    if (!open_game_window(*agent_mode, *qa_frames, *render_120)) return 1;
    configure_game_clock(*agent_mode, *seed, *qa_frames);
    return 0;
}
static bool game_systems_ready(const multiplayer_game_t *game)
{
    return game->aircraft_mgr && game->powerup_mgr && game->match &&
        game->world && game->input_system && game->effects && game->weapons;
}
static bool game_frame_pending(unsigned limit, unsigned rendered)
{
    return (!limit || rendered < limit) && !WindowShouldClose();
}
static int game_frame_result(unsigned limit, unsigned rendered)
{
    if (limit && rendered != limit) {
        fprintf(stderr, "Sky Combat: closed after %u of %u QA frames\n",
                rendered, limit);
        return 1;
    }
    return 0;
}

static void read_keyboard_flight_stick(const multiplayer_game_t *game,
                                       float *stick_x, float *stick_y)
{
    if (!game->input_system->model.connected) {
        *stick_x = 0.0f;
        *stick_y = 0.0f;
        if (IsKeyDown(KEY_LEFT) || IsKeyDown(KEY_A)) *stick_x = -1.0f;
        if (IsKeyDown(KEY_RIGHT) || IsKeyDown(KEY_D)) *stick_x = 1.0f;
        if (IsKeyDown(KEY_UP) || IsKeyDown(KEY_W)) *stick_y = -1.0f;  /* Up = negative Y */
        if (IsKeyDown(KEY_DOWN) || IsKeyDown(KEY_S)) *stick_y = 1.0f;   /* Down = positive Y */
    }
}

static input_state_fast_t sample_pilot(const multiplayer_game_t *game,
                                       input_state_fast_t input, bool external)
{
    if (!external && !game->input_system->model.connected) {
        read_keyboard_flight_stick(game, &input.move_x, &input.move_y);
        if (!game->paced) input.speed_boost |= IsKeyPressed(KEY_SPACE);
        input.brake |= IsKeyDown(KEY_LEFT_SHIFT);
        input.fire_guns |= IsKeyDown(KEY_LEFT_CONTROL);
    }
    return input;
}

/* --capture only: ask the readback to sample the pixels at the player's
 * aircraft, projected through the camera that drew this frame. */
static void set_capture_probe(const multiplayer_game_t *game, struct sky_agent_capture *capture)
{
    if (!game->capture_view) return;
    const managed_aircraft_t *player = aircraft_manager_get(game->aircraft_mgr, game->local_player_id);
    int screen_width = GetScreenWidth(), screen_height = GetScreenHeight();
    if (!player || !player->aircraft || screen_width < 1 || screen_height < 1) return;
    Vector2 at = GetWorldToScreen(player->aircraft->position, game->camera);
    capture->probe_want = true;
    capture->probe_x = (int)(at.x * (float)GetRenderWidth() / (float)screen_width);
    capture->probe_y = (int)(at.y * (float)GetRenderHeight() / (float)screen_height);
}

static void render_ultimate_frame(multiplayer_game_t *game, float game_time,
                                  const struct sky_expr_hud *part_hud,
                                  const struct sky_expr_notice *notice,
                                  struct sky_agent_capture *capture)
{
    BeginDrawing();
    ClearBackground(BLACK);
    if (game->world->orbital) cyberpunk_world_draw_skybox(game->world);
    BeginMode3D(game->camera);

    /* Draw world */
    cyberpunk_world_draw(game->world, game->camera);

    /* Draw aircraft with effects */
    for (int i = 0; i < game->aircraft_mgr->aircraft_count; i++) {
        render_aircraft_ultimate(&game->aircraft_mgr->aircraft[i], game_time);
    }

    /* Draw power-ups */
    for (int i = 0; i < game->powerup_mgr->spawn_point_count; i++) {
        render_powerup_ultimate(&game->powerup_mgr->powerups[i], game->effects, game_time);
    }

    /* Draw weapons */
    weapons_draw(game->weapons);

    /* Draw effects */
    effects_draw(game->effects, game->camera);

    EndMode3D();

    /* Speed effects */
    draw_speed_effects(game);

    /* UI and effects */
    effects_draw_ui(game->effects, GetScreenWidth(), GetScreenHeight());
    render_game_hud(part_hud,notice,game);

    /* Damage flash */
    if (game->damage_flash > 0) {
        DrawRectangle(0, 0, GetScreenWidth(), GetScreenHeight(), 
                     Fade(RED, game->damage_flash * 0.3f));
    }
    render_match_flow(game);

    if (capture) {
        set_capture_probe(game, capture);
        sky_agent_capture_frame(capture);
    }
    if (game->metric_start > 0)
        game->metric_work_ms = (float)((GetTime() - game->metric_start) * 1000.0);
    EndDrawing();
}

static bool game_action_pressed(multiplayer_game_t *game,
                                const input_state_fast_t *input, bool external)
{
    if (game->paced) {
        bool pressed = game->paced_action_pending;
        game->paced_action_pending = false;
        return pressed;
    }
    bool down = input->fire_guns;
    if (!external)
        down = down || IsKeyPressed(KEY_ENTER) || IsKeyPressed(KEY_R) ||
            IsKeyPressed(KEY_LEFT_CONTROL);
    if (!down) {
        game->action_latched = false;
        return false;
    }
    if (game->action_latched) return false;
    game->action_latched = true;
    return true;
}

static void game_reset_effects(effects_manager_t *effects)
{
    for (int i = 0; i < effects->max_effects; ++i)
        effects->effects[i].active = false;
    for (int i = 0; i < effects->max_particles; ++i)
        effects->global_particles[i].active = false;
    memset(effects->feedbacks, 0, (size_t)effects->max_feedbacks * sizeof(effects->feedbacks[0]));
    effects->active_effects = 0;
    effects->active_particles = 0;
    effects->active_feedbacks = 0;
    effects->screen_shake = 0;
    effects->motion_blur = 0;
    effects->chromatic_aberration = 0;
    effects->flash_intensity = 0;
    effects->time_scale = 1.0f;
    effects->bullet_time_active = false;
    effects->bullet_time_remaining = 0;
}

static void game_restart_presentation(multiplayer_game_t *game)
{
    weapons_reset(game->weapons);
    game_reset_effects(game->effects);
    game->boost_timer = 0;
    game->damage_flash = 0;
    game->speed_lines_intensity = 0;
    game->camera_yaw = 0;
    sky_game_runtime_reseed();
}

static void game_finish_match(multiplayer_game_t *game)
{
    game->flow = GAME_FLOW_ENDED;
    int score = game->match->team_scores[0];
    if (!game->qa_mode && score > game->best_score) {
        game->best_score = score;
        if (!score_store_save(score)) {
            game->score_save_failed = true;
            fprintf(stderr, "Sky Combat: could not save best score %d\n", score);
        }
    }
    printf("Sky Combat: match ended red=%d blue=%d winner_team=%d best=%d\n",
           game->match->team_scores[0], game->match->team_scores[1],
           game->match->winning_team, game->best_score);
}

static void render_match_flow(const multiplayer_game_t *game)
{
    if (game->flow == GAME_FLOW_PLAYING) return;
    int width = GetScreenWidth(), height = GetScreenHeight();
    DrawRectangle(0, 0, width, height, Fade(BLACK, 0.72f));
    const char *title = SKY_FIREWALL_TITLE;
    const char *result = NULL;
    if (game->flow == GAME_FLOW_ENDED) {
        if (game->match->winning_team < 0) result = "DRAW";
        else result = game->match->winning_team == 0 ? "YOU WIN" : "YOU LOSE";
    }
    int title_size = width >= 1200 ? 44 : 32;
    DrawText(title, width / 2 - MeasureText(title, title_size) / 2,
             height / 2 - 190, title_size, SKYBLUE);
    if (result)
        DrawText(result, width / 2 - MeasureText(result, 56) / 2,
                 height / 2 - 105, 56,
                 game->match->winning_team == 0 ? GOLD : WHITE);
    char score[128];
    snprintf(score, sizeof(score), "RED %d  -  BLUE %d     BEST %d",
             game->match->team_scores[0], game->match->team_scores[1],
             game->best_score);
    DrawText(score, width / 2 - MeasureText(score, 30) / 2,
             height / 2 - 30, 30, WHITE);
    const char *action = game->flow == GAME_FLOW_START
        ? "ENTER / FIRE TO START" : "R / FIRE TO RESTART";
    DrawText(action, width / 2 - MeasureText(action, 32) / 2,
             height / 2 + 45, 32, GOLD);
    DrawText("WASD / ARROWS: FLY   LCTRL: GUNS   SPACE: BOOST   SHIFT: THROTTLE",
             width / 2 - MeasureText("WASD / ARROWS: FLY   LCTRL: GUNS   SPACE: BOOST   SHIFT: THROTTLE", 20) / 2,
             height / 2 + 105, 20, GRAY);
    if (game->score_save_failed)
        DrawText("BEST SCORE SAVE UNAVAILABLE", 20, height - 35, 20, RED);
}

static double game_metrics_begin(multiplayer_game_t *game, float *interval_ms)
{
    double started = game->metrics_enabled ? GetTime() : 0;
    game->metric_start = started;
    *interval_ms = game->metrics_enabled && game->metric_previous > 0
        ? (float)((started - game->metric_previous) * 1000.0) : -1.0f;
    if (game->metrics_enabled) game->metric_previous = started;
    return started;
}

static void game_metrics_end(multiplayer_game_t *game, double started,
                             float interval_ms, bool external_input)
{
    if (game->metrics_enabled)
        sky_game_metrics_record(game->metric_work_ms,
                                (float)((GetTime() - started) * 1000.0),
                                interval_ms, external_input);
}

static input_state_fast_t game_read_input(multiplayer_game_t *game,
                                          const input_state_fast_t *external_input)
{
    if (external_input) return *external_input;
    input_view_fast_t view = input_mvc_fast_update(game->input_system);
    return input_view_get_state(view);
}

static void present_flight_tick(multiplayer_game_t *game, input_state_fast_t input,
                                const struct fly_flight_events *events, float dt)
{
    const struct fly_flight_pilot_event *pilot = &events->pilots[0];
    if (pilot->boosted) {
        effects_sonic_boom(game->effects, pilot->position, pilot->forward);
        effects_screen_shake(game->effects, 3.0f, 0.5f);
        effects_screen_flash(game->effects, SKYBLUE, 0.3f);
        effects_spawn_powerup_collect(game->effects, pilot->position, SKYBLUE);
    }
    if (pilot->fired) {
        weapons_fire_bullet(game->weapons, pilot->position, pilot->forward, pilot->yaw);
        effects_spawn_laser_hit(game->effects, pilot->position, pilot->forward, YELLOW);
    }

    game->boost_timer = game->flight.boost_timer[0];
    if (game->boost_timer > 0) game->speed_lines_intensity = 1.0f;
    else if (input.brake) game->speed_lines_intensity = 0.6f;
    else game->speed_lines_intensity = fmaxf(0, game->speed_lines_intensity - dt * 2);
    game->camera_yaw += input.camera_x * 100.0f * dt;

    weapons_update(game->weapons, dt);
    effects_update(game->effects, dt);
    update_camera_ultimate(game, dt);
    for (unsigned i = 0; i < events->pickup_count; ++i) {
        effects_spawn_powerup_collect(game->effects, events->pickups[i].position, events->pickups[i].color);
        effects_show_achievement(game->effects, "POWER-UP!");
    }
    if (game->damage_flash > 0) game->damage_flash -= dt;
    update_damage_smoke(game);
    if (events->finished) game_finish_match(game);
}

static bool bind_flight(multiplayer_game_t *game, uint32_t seed)
{
    const struct fly_config config = {FLY_SIM_REVISION, seed, 1, 0};
    game->flight = (struct fly_flight){
        .aircraft = game->aircraft_mgr, .powerups = game->powerup_mgr, .match = game->match,
        .aircraft_ids = {game->local_player_id, -1}, .rng = seed,
        .waiting_to_start = game->flow == GAME_FLOW_START,
    };
    return fly_init(&game->flight.session, &config) == FLY_OK;
}

static void advance_flight_tick(multiplayer_game_t *game, input_state_fast_t input, bool action,
                                const struct sky_expr_option *option, struct sky_expr_hud *hud,
                                struct sky_expr_notice *notice)
{
    /* The headless entrypoint fixtures can supply a prebuilt world. */
    if (!game->flight.session.state.config.epoch && !bind_flight(game, 1)) return;
    const struct fly_pilot_input pilots[FLY_PILOT_SLOTS] = {
        {.present = true, .actions = fly_flight_actions(input.move_x, input.move_y,
            input.brake, input.fire_guns, input.speed_boost,
            action || (game->qa_mode && game->flow == GAME_FLOW_ENDED))},
        {0}, /* Offline keeps the remaining roster under AI control. */
    };
    struct fly_flight_events events;
    uint32_t tick = game->flight.session.state.tick;
    if (fly_flight_step(&game->flight, tick, pilots, &events) != FLY_OK) {
        fprintf(stderr, "Sky Combat: flight step refused at tick %u\n", tick);
        return;
    }
    if (events.restarted) {
        game_restart_presentation(game);
        update_part_hud(option, game, hud, false, notice);
    }
    if (events.played) {
        game->flow = GAME_FLOW_PLAYING;
        present_flight_tick(game, input, &events, 1.0f / FLY_STEP_HZ);
    }
}

static int16_t qa_axis(float value)
{
    if (value >= 1.0f) return INT16_MAX;
    if (value <= -1.0f) return -INT16_MAX;
    return isfinite(value) ? (int16_t)(value * INT16_MAX) : 0;
}

/* Snapshot before presentation polls the next frame's keyboard state. */
static struct zplaytest_frame qa_input_frame(const multiplayer_game_t *game,
                                             input_state_fast_t input)
{
    uint32_t buttons = game->input_system->model.actions;
    if (!game->input_system->model.connected) {
        read_keyboard_flight_stick(game, &input.move_x, &input.move_y);
        if (IsKeyPressed(KEY_SPACE)) buttons |= ACTION_SPEED_BOOST;
        if (IsKeyDown(KEY_LEFT_SHIFT)) buttons |= ACTION_BRAKE;
        if (IsKeyDown(KEY_LEFT_CONTROL)) buttons |= ACTION_FIRE_GUNS;
    }
    /* Reserve the next bit after the model actions for start/restart. */
    if (IsKeyPressed(KEY_ENTER) || IsKeyPressed(KEY_R) || IsKeyPressed(KEY_LEFT_CONTROL))
        buttons |= 1u << 6;
    return (struct zplaytest_frame){
        .buttons_mask = buttons,
        .axes = {qa_axis(input.move_x), qa_axis(input.move_y),
                 qa_axis(input.camera_x), qa_axis(input.camera_y)}
    };
}

static void advance_ultimate_frame(multiplayer_game_t *game,
                                   const struct sky_expr_option *option,
                                   struct sky_expr_hud *part_hud,
                                   struct sky_expr_notice *notice,
                                   float *game_time, unsigned *rendered_frames,
                                   const input_state_fast_t *external_input,
                                   struct sky_agent_capture *capture)
{
    float interval_ms;
    double metric_start = game_metrics_begin(game, &interval_ms);
    float dt = external_input || game->capture_view || game->fixed_step ? 1.0f / 60.0f : GetFrameTime();
    if (external_input || game->fixed_step) {
        sky_game_runtime_tick();
        *game_time = (float)sky_game_runtime_time();
    } else *game_time += dt;
    if (!external_input) poll_part_hud(option,game,part_hud,notice,dt);
    else sky_expr_notice_tick(notice, dt);
    input_state_fast_t input = game_read_input(game, external_input);
    if (game->qa_mode) game->qa_input = qa_input_frame(game, input);
    bool external = external_input != NULL;
    bool action = game_action_pressed(game, &input, external);
    bool boost_down = input.speed_boost;
    input.speed_boost = boost_down && !game->boost_down;
    game->boost_down = boost_down;
    advance_flight_tick(game, sample_pilot(game, input, external), action,
                        option, part_hud, notice);
    render_ultimate_frame(game, *game_time, part_hud, notice, capture);
    game_metrics_end(game, metric_start, interval_ms, external_input != NULL);
    ++*rendered_frames;
}

#ifndef ZCL_BUILD_SOURCE_ID
#define ZCL_BUILD_SOURCE_ID "unknown"
#endif
#define SKY_COMBAT_PROGRAM_VERSION 1

/* One monotonic origin per process, sampled at main entry. */
static struct sky_qa_timing qa_timing;

/* `--version` alone: identity only, before any window or option parsing. */
static bool game_version_requested(int argc, char **argv)
{
    return argc == 2 && argv[1] && strcmp(argv[1], "--version") == 0;
}

/* Same build identity the node reports: ZCL_BUILD_SOURCE_ID, the 64-hex
 * source-tree digest the Makefile stamps (`z23 --version` prints its first 12). */
static int game_print_version(void)
{
    printf("z23-skycombat v%d (source %.12s)\n", SKY_COMBAT_PROGRAM_VERSION,
           ZCL_BUILD_SOURCE_ID);
    printf("source-id %s\n", ZCL_BUILD_SOURCE_ID);
    return fflush(stdout) == 0 ? 0 : 1;
}

/* Simulation state at the last frame: every aircraft pose, health and tally
 * plus the team scores. Two --qa-frames runs agree on it iff they did the same work. */
static uint64_t game_state_digest(const multiplayer_game_t *game)
{
    uint64_t digest = SKY_QA_DIGEST_SEED;
    int count = game->aircraft_mgr->aircraft_count;
    digest = sky_qa_digest_i32(digest, count);
    for (int i = 0; i < count && i < MAX_MANAGED_AIRCRAFT; ++i) {
        const managed_aircraft_t *ship = &game->aircraft_mgr->aircraft[i];
        const float pose[] = {ship->aircraft->position.x, ship->aircraft->position.y,
                              ship->aircraft->position.z, ship->aircraft->yaw,
                              ship->aircraft->pitch, ship->aircraft->roll, ship->health};
        for (size_t k = 0; k < sizeof(pose) / sizeof(pose[0]); ++k)
            digest = sky_qa_digest_f32(digest, pose[k]);
        digest = sky_qa_digest_i32(digest, ship->kills);
        digest = sky_qa_digest_i32(digest, ship->deaths);
    }
    for (int team = 0; team < 4; ++team)
        digest = sky_qa_digest_i32(digest, game->match->team_scores[team]);
    return digest;
}

/* rlgl has loaded GLAD and the window still owns the current context. */
static bool qa_gpu_report(const struct sky_qa_summary *summary)
{
    struct sky_qa_gpu_info gpu;
    char line[4096];
    sky_qa_gpu_info_populate(&gpu, "OpenGL",
        glGetString ? (const char *)glGetString(GL_VENDOR) : NULL,
        glGetString ? (const char *)glGetString(GL_RENDERER) : NULL,
        glGetString ? (const char *)glGetString(GL_VERSION) : NULL, summary->frames);
    if (!sky_qa_gpu_report_format(&gpu, summary, line, sizeof(line))) {
        fputs("Sky Combat: QA GPU report did not fit\n", stderr);
        return false;
    }
    return puts(line) >= 0;
}

static bool qa_timing_report(const multiplayer_game_t *game)
{
    struct sky_qa_summary summary;
    char line[256];
    if (!sky_qa_timing_summarize(&qa_timing, &summary)) return false;
    summary.state_digest = game_state_digest(game);
    if (!sky_qa_summary_format(&summary, line, sizeof(line))) {
        fputs("Sky Combat: QA frame-time line did not fit\n", stderr);
        return false;
    }
    puts(line);
    return !game->gpu_report || qa_gpu_report(&summary);
}

/* Poll once per presentation; retain one-shot input until a simulation tick. */
static void advance_paced_frame(multiplayer_game_t *game,
                                const struct sky_expr_option *option,
                                struct sky_expr_hud *hud,
                                struct sky_expr_notice *notice,
                                struct sky_render_pacing *pacing,
                                float *game_time, unsigned *rendered)
{
    float interval_ms;
    double metric_start = game_metrics_begin(game, &interval_ms);
    input_state_fast_t input = game_read_input(game, NULL);
    bool controller_fire = input.fire_guns;
    input = sample_pilot(game, input, false);
    game->paced_fire_pending |= input.fire_guns;
    game->paced_controller_boost_pending |= input.speed_boost && !game->boost_down;
    game->boost_down = input.speed_boost;
    if ((controller_fire && !game->action_latched) || IsKeyPressed(KEY_ENTER) ||
        IsKeyPressed(KEY_R) || IsKeyPressed(KEY_LEFT_CONTROL)) game->paced_action_pending = true;
    game->action_latched = controller_fire;
    if (!game->input_system->model.connected && IsKeyPressed(KEY_SPACE))
        game->paced_boost_pending = true;
    double elapsed = GetFrameTime();
    unsigned ticks = sky_render_pacing_advance(pacing, elapsed);
    poll_part_hud(option, game, hud, notice, (float)(isfinite(elapsed) && elapsed > 0
                  ? fmin(elapsed, 0.1) : 0));
    for (unsigned i = 0; i < ticks; ++i) {
        sky_game_runtime_tick();
        *game_time = (float)sky_game_runtime_time();
        input_state_fast_t tick_input = input;
        tick_input.fire_guns |= game->paced_fire_pending;
        tick_input.speed_boost = game->paced_controller_boost_pending || game->paced_boost_pending;
        game->paced_fire_pending = false;
        game->paced_controller_boost_pending = false;
        game->paced_boost_pending = false;
        bool action_pending = game_action_pressed(game, &tick_input, false);
        advance_flight_tick(game, tick_input, action_pending, option, hud, notice);
    }
    render_ultimate_frame(game, *game_time, hud, notice, NULL);
    game_metrics_end(game, metric_start, interval_ms, false);
    ++*rendered;
}

/* The windowed (non-agent) loop. QA runs time each frame with a monotonic
 * clock into fixed storage; interactive runs take no timing at all. */
static int run_frame_loop(multiplayer_game_t *game, const struct sky_expr_option *option,
                          struct sky_expr_hud *part_hud, struct sky_expr_notice *notice,
                          unsigned qa_frames,
                          const char *capture_path)
{
    struct sky_agent_capture shot = {0};
    float game_time = 0;
    unsigned rendered_frames = 0;
    struct sky_render_pacing pacing = {0};
    while (game_frame_pending(qa_frames, rendered_frames)) {
        sky_game_raise_apply();
        bool last = capture_path && rendered_frames + 1 == qa_frames;
        uint64_t began = qa_frames ? sky_qa_now_us() : 0;
        if (game->paced)
            advance_paced_frame(game, option, part_hud, notice, &pacing,
                                &game_time, &rendered_frames);
        else
            advance_ultimate_frame(game, option, part_hud, notice,
                                   &game_time, &rendered_frames, NULL, last ? &shot : NULL);
        if (qa_frames) sky_qa_timing_record(&qa_timing, began, sky_qa_now_us(), game->qa_input);
    }
    int result = game_frame_result(qa_frames, rendered_frames);
    if (!result && capture_path && !game_capture_save(capture_path, &shot)) result = 1;
    free(shot.png);
    if (qa_frames && !qa_timing_report(game)) result = 1;
    return result;
}

struct game_agent_context {
    multiplayer_game_t *game;
    const struct sky_expr_option *option;
    struct sky_expr_hud *hud;
    struct sky_expr_notice *notice;
    float time;
    unsigned frames;
};

static input_mvc_fast_t *game_input_create(bool external)
{
    if (!external) return input_mvc_fast_create();
    /* External sessions need the model/view for HUD state, but never open or
     * poll a hardware controller. The normal destructor accepts NULL controller. */
    input_mvc_fast_t *input = calloc(1, sizeof(*input));
    if (!input) return NULL;
    input_model_fast_init(&input->model);
    input->view = input_view_fast_create(&input->model);
    return input;
}

static void game_agent_frame(void *context, const input_state_fast_t *input,
    struct sky_agent_observation *state, struct sky_agent_capture *capture)
{
    struct game_agent_context *agent = context;
    if (input) {
        advance_ultimate_frame(agent->game, agent->option, agent->hud, agent->notice,
            &agent->time, &agent->frames, input, capture);
    } else {
        render_ultimate_frame(agent->game, agent->time,
                               agent->hud, agent->notice, capture);
    }
    *state = (struct sky_agent_observation){.frame = agent->frames, .time = sky_game_runtime_time()};
    managed_aircraft_t *player = aircraft_manager_get(agent->game->aircraft_mgr,
                                                      agent->game->local_player_id);
    if (player && player->aircraft) {
        state->player_present = true;
        state->x = player->aircraft->position.x;
        state->y = player->aircraft->position.y;
        state->z = player->aircraft->position.z;
        state->yaw = player->aircraft->yaw;
        state->speed = player->aircraft->speed;
        state->health = player->health;
    }
    state->match_started = agent->game->match->match_started;
    state->match_ended = agent->game->match->match_ended;
    state->score_red = agent->game->match->team_scores[0];
    state->score_blue = agent->game->match->team_scores[1];
    state->winning_team = agent->game->match->winning_team;
    state->best_score = agent->game->best_score;
}

static bool game_init(multiplayer_game_t *game, unsigned qa_frames,
                      bool agent_mode, const struct sky_expr_option *option,
                      struct sky_expr_hud *part_hud, struct sky_expr_notice *notice,
                      const char *capture_path, uint32_t seed)
{
    game->agent_mode = agent_mode;
    game->metrics_enabled = true;
    game->flight.rng = seed;
    game->aircraft_mgr = fly_flight_create_offline_roster(&game->flight);
    game->powerup_mgr = powerup_manager_create();
    game->match = match_state_create(MATCH_TYPE_TEAM_DEATHMATCH);
    game->world = cyberpunk_world_create();
    game->input_system = game_input_create(agent_mode);
    game->effects = effects_create(1000, 10000);
    game->weapons = weapons_create();
    if (!game_systems_ready(game)) {
        fprintf(stderr, "Failed to create game systems\n");
        return false;
    }
    report_game_input(game);
    game->match->rules.score_limit = 3;
    game->match->rules.time_limit = 15.0f;
    game->match->rules.respawn_time = 3.0f;
    game->match->rules.friendly_fire = false;
    game->match->rules.team_count = 2;
    game->qa_mode = qa_frames != 0;
    game->best_score = game->qa_mode ? 0 : score_store_load();
    game->flow = qa_frames || agent_mode ? GAME_FLOW_PLAYING : GAME_FLOW_START;
    if (game->flow == GAME_FLOW_PLAYING && !match_state_begin(game->match)) {
        fprintf(stderr, "Could not begin match\n");
        return false;
    }
    game->local_player_id = 0;
    uint32_t roster_rng = game->flight.rng;
    if (!bind_flight(game, seed)) return false;
    game->flight.rng = roster_rng;
    Vector3 spawn_points[] = {
        {0, 100, 0}, {150, 50, 150}, {-150, 50, 150}, {150, 50, -150},
        {-150, 50, -150}, {0, 150, 200}, {0, 150, -200}, {200, 75, 0}, {-200, 75, 0}
    };
    for (int i = 0; i < 9; i++)
        powerup_manager_add_spawn_point(game->powerup_mgr, spawn_points[i],
                                        POWERUP_HEALTH + (i % 8), 20.0f);
    game->camera.position = (Vector3){0, 50, -50};
    game->camera.target = (Vector3){0, 50, 0};
    game->camera.up = (Vector3){0, 1, 0};
    game->camera.fovy = 65.0f;
    game->camera.projection = CAMERA_PERSPECTIVE;
    game->camera_distance = 35.0f;
    game->motion_blur_enabled = true;
    game->capture_view = capture_path != NULL;
    game->fixed_step = qa_frames != 0;
    cyberpunk_world_generate(game->world, 42);
    cyberpunk_set_theme_full_node_firewall(game->world);
    sky_game_runtime_reseed();
    update_part_hud(option, game, part_hud, false, notice);
    return true;
}

static int game_run(multiplayer_game_t *game, unsigned qa_frames,
                    bool agent_mode, struct sky_agent_session *session,
                    const struct sky_expr_option *option,
                    struct sky_expr_hud *part_hud, struct sky_expr_notice *notice,
                    const char *capture_path)
{
    sky_game_metrics_reset();
    int result;
    if (agent_mode) {
        struct game_agent_context context = {game, option, part_hud, notice, 0, 0};
        result = sky_agent_run(session, &context, game_agent_frame);
    } else {
        result = run_frame_loop(game, option, part_hud, notice, qa_frames, capture_path);
    }
    sky_game_metrics_report();
    return result;
}

int main(int argc, char **argv) {
    sky_qa_timing_begin(&qa_timing, sky_qa_now_us());
    if (game_version_requested(argc, argv)) return game_print_version();
    unsigned qa_frames;
    bool agent_mode = false;
    struct sky_agent_session session = {0};
    struct sky_expr_option option;
    static struct sky_expr_hud part_hud;
    struct sky_expr_notice notice={0};
    const char *capture_path = NULL;
    bool render_120 = false, gpu_report = false;
    uint32_t seed;
    int launch = prepare_game_window(argc, argv, &qa_frames, &option, &agent_mode, &session,
                                     &capture_path, &render_120, &gpu_report, &seed);
    if (launch) { sky_agent_close(&session); return launch; }
    multiplayer_game_t game = {0};
    if (!game_init(&game, qa_frames, agent_mode, &option, &part_hud, &notice, capture_path, seed)) {
        destroy_game_systems(&game);
        CloseWindow();
        sky_agent_close(&session);
        return 1;
    }
    game.paced = !game.fixed_step && !agent_mode;
    game.gpu_report = gpu_report;
    int result = game_run(&game, qa_frames, agent_mode, &session, &option,
                          &part_hud, &notice, capture_path);
    destroy_game_systems(&game);
    CloseWindow();
    if (!sky_agent_close(&session)) result = 1;
    return result;
}
