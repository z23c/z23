/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * A seeds, edits, builds, opens and signs a share. B receives, plays,
 * previews and keeps the same version. With A and its share removed, B
 * reopens the kept app and exports it to C. C refuses a damaged export,
 * then consents to the intact one, builds, previews, keeps and reopens it.
 * All three images must have identical hashes. The journey permits only
 * local Unix sockets, including the connection to its private Xvfb.
 *
 * make t-fast-exact ONLY=app_journey_skycombat ZCL_TEST_DISPLAY_APPS=1 */

#if !defined(_WIN32) && !defined(_DEFAULT_SOURCE)
#define _DEFAULT_SOURCE
#endif

#include "test/test_core.h"
#include "test/app_seed_fixture.h"
#include "test/host_tool_capture.h"
#include "test/app_ui_fixture.h"

#include "chain/chainparams.h"
#include "platform/time_compat.h"
#include "command/native_app_launch.h"
#include "command/native_app_library_command.h"
#include "command/native_app_receive_preview.h"
#include "command/native_app_confirm.h"
#include "command/app_selection.h"
#include "base/hex.h"

#if defined(__linux__)
#include "command/native_app_host_browser.h"
#include "crypto/sha256.h"
#include "platform/os_sandbox.h"
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <math.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

/* UCRT has no setenv/unsetenv. _putenv_s copies, and an empty value drops it. */
static int ajs_setenv(const char *k, const char *v)
{
#if defined(_WIN32)
    return _putenv_s(k, v) == 0 ? 0 : -1;
#else
    return setenv(k, v, 1);
#endif
}

static int ajs_unsetenv(const char *k)
{
#if defined(_WIN32)
    return _putenv_s(k, "") == 0 ? 0 : -1;
#else
    return unsetenv(k);
#endif
}

struct ajs_world {
    char root[512];
    char source[1200];
    pid_t xvfb;
    struct asf_journey j;
    char sha256_a[65], sha256_b[65], sha256_c[65];
    int commands_c;
};

static bool ajs_world_init(struct ajs_world *w, const char *root)
{
    (void)snprintf(w->root, sizeof(w->root), "%s", root);
    return getcwd(w->source, sizeof(w->source)) &&
        asf_journey_init(&w->j, "skycombat", w->source, w->root);
}

static bool ajs_sha256(const char *path, char hex[65])
{
    FILE *in = fopen(path, "rb");
    if (!in) return false;
    struct sha256_ctx hash;
    unsigned char block[65536], digest[32];
    size_t n;
    sha256_init(&hash);
    while ((n = fread(block, 1, sizeof(block), in)) != 0)
        sha256_write(&hash, block, n);
    bool complete = feof(in) && !ferror(in);
    if (fclose(in) != 0 || !complete) return false;
    sha256_finalize(&hash, digest);
    zcl_hex_encode(digest, sizeof(digest), hex);
    return true;
}

static int ajs_a(struct ajs_world *w)
{
    int failures = 0;
    TEST("app journey skycombat A: copy seeds the game with the owner key, "
         "edit one constant, save, build, open, 120 QA frames, share") {
        ASSERT(asf_journey_copy(&w->j));
        ASSERT(asf_replace(w->j.a_copy, "src/views/camera_controller.c",
                           "#define DEFAULT_FOV 60.0f",
                           "#define DEFAULT_FOV 65.0f"));
        ASSERT(asf_journey_save_build_open(&w->j));
        ASSERT(asf_journey_share(&w->j));
        ASSERT_EQ(asf_qa_frames(w->j.path_shared), 0);
        ASSERT(ajs_sha256(w->j.path_shared, w->sha256_a));
        PASS();
    } _test_next:;
    return failures;
}

static bool ajs_step_yaw(FILE *out, double *yaw)
{
    char line[2048];
    rewind(out);
    if (!fgets(line, sizeof(line), out)) return false;
    struct json_value reply;
    json_init(&reply);
    bool parsed = json_read(&reply, line, strlen(line));
    const struct json_value *player = json_get(&reply, "player");
    const struct json_value *angle = json_get(player, "yaw");
    bool ok = parsed && json_get_bool(json_get(&reply, "ok")) &&
        json_get_int(json_get(&reply, "id")) == 1 &&
        json_get_int(json_get(&reply, "frame")) == 12 &&
        angle && (angle->type == JSON_INT || angle->type == JSON_REAL);
    if (ok) *yaw = json_get_real(angle);
    json_free(&reply);
    return ok;
}

static bool ajs_gameplay_step(const char *image, const char *controls, double *yaw)
{
    FILE *in = tmpfile(), *out = tmpfile();
    struct app_ui_child child = {.pid = -1};
    const char *argv[] = {image, "--agent-stdio", "--seed=1", NULL};
    uint32_t code = UINT32_MAX;
    bool ok = in && out &&
        fprintf(in, "{\"v\":1,\"id\":1,\"op\":\"step\",\"frames\":12,\"input\":%s}\n"
                    "{\"v\":1,\"id\":2,\"op\":\"close\"}\n", controls) > 0 &&
        fflush(in) == 0 && fseek(in, 0, SEEK_SET) == 0 &&
        app_ui_spawn(&child, argv, fileno(in), fileno(out), STDERR_FILENO) &&
        app_ui_wait(&child, 30000, &code) == PLATFORM_PROCESS_WAIT_EXITED &&
        code == 0 && ajs_step_yaw(out, yaw);
    bool stopped = app_ui_stop(&child);
    if (in) (void)fclose(in);
    if (out) (void)fclose(out);
    return ok && stopped;
}

static bool ajs_gameplay(const char *image)
{
    double neutral = 0, steered = 0;
    bool ok = ajs_gameplay_step(image, "{}", &neutral) &&
        ajs_gameplay_step(image, "{\"move_x\":1}", &steered);
    printf("  [B gameplay: frame=12 neutral_yaw=%.6f steered_yaw=%.6f replies_ok=%d]\n",
           neutral, steered, ok);
    return ok && isfinite(neutral) && isfinite(steered) && fabs(steered - neutral) > 1.0;
}

/* The front-door handler runs in process; this does not claim a fresh CLI
 * process or My Apps recovery. Stop the launched game before assertions. */
static bool ajs_b_reopen(struct asf_journey *j)
{
    struct asf_door run;
    char image[80], question[512];
    asf_door_run(j->b_home, j->b_home, j->b_datadir, "open", j->b_copy,
                 ZCL_CLI_CONFIRM_ASK, &run);
    ++j->commands_b;
    bool stopped = asf_alive_then_stop(asf_door_pid(run.text));
    (void)asf_door_line(&run, "image_sha3", image, sizeof(image));
    int n = snprintf(question, sizeof(question), "Run %s's build %.16s?",
                     j->b_copy, j->image_b);
    bool consent = n > 0 && (size_t)n < sizeof(question) && run.asked &&
                   strcmp(run.question, question) == 0;
    bool same = !strcmp(image, j->image_b) && !strcmp(image, j->image_shared);
    if (run.rc || !stopped || !consent || !same)
        printf("  [receiver reopen: rc=%d stopped=%d consent=%d same=%d]\n%s",
               run.rc, stopped, consent, same, run.text);
    return run.rc == 0 && stopped && consent && same;
}

/* A fresh CLI process opens B's saved copy; always stop a reported game
 * before evaluating the response. */
static bool ajs_cli_prepare(const struct ajs_world *w, char *binary, size_t bcap,
                            char *datadir, size_t dcap)
{
    const struct asf_journey *j = &w->j;
    int n = snprintf(binary, bcap, "%s/build/bin/z23-dev", w->source);
    int d = snprintf(datadir, dcap, "-datadir=%s", j->b_datadir);
    if (n <= 0 || (size_t)n >= bcap || d <= 0 || (size_t)d >= dcap ||
        !j->b_copy[0] || strchr(j->b_copy, '/') || !strcmp(j->b_copy, ".") ||
        !strcmp(j->b_copy, "..") || ajs_setenv("HOME", j->b_home) != 0 ||
        chdir(j->b_home) != 0) return false;
    return true;
}

static FILE *ajs_open_children(void)
{
    char path[96];
    (void)snprintf(path, sizeof(path), "/proc/self/task/%ld/children", (long)getpid());
    return fopen(path, "r");
}

/* The CLI's adopted descendants remain in this harness's custody even if
 * its output is lost. Enumerate only direct children, bounded and complete. */
static bool ajs_children(pid_t pids[32], size_t *count)
{
    char text[4096];
    *count = 0;
    FILE *f = ajs_open_children();
    if (!f) return false;
    size_t n = fread(text, 1, sizeof(text) - 1, f);
    bool read_ok = !ferror(f) && feof(f);
    bool close_ok = fclose(f) == 0;
    if (!read_ok || !close_ok) return false;
    text[n] = '\0';
    char *p = text;
    while (*p) {
        while (*p == ' ') p++;
        if (!*p) break;
        char *end = NULL; errno = 0;
        long pid = strtol(p, &end, 10);
        if (errno || end == p || pid <= 1 || pid > INT_MAX || *count == 32) return false;
        pids[(*count)++] = (pid_t)pid;
        p = end;
    }
    return true;
}

struct ajs_custody {
    pid_t display;
    const char *cli, *game, *make, *shell;
    long reported;
    uint64_t reported_token;
    bool saw_game, saw_reported;
};

static bool ajs_reported_matches(const struct ajs_custody *c, pid_t pid, uint64_t born)
{ return (long)pid == c->reported && (!c->reported_token || c->reported_token == born); }

static bool ajs_child_identify(pid_t pid, struct ajs_custody *c)
{
    char image[APP_LAUNCH_PATH_MAX], again[APP_LAUNCH_PATH_MAX];
    uint64_t born = 0, check = 0;
    if (!app_proc_identity(pid, image, &born) || !born ||
        (strcmp(image, c->cli) && strcmp(image, c->game) &&
         (!c->make || strcmp(image, c->make)) && (!c->shell || strcmp(image, c->shell))) ||
        !app_proc_identity(pid, again, &check) || check != born || strcmp(image, again)) {
        fprintf(stderr, "receiver CLI: unknown adopted child pid=%ld\n", (long)pid);
        return false;
    }
    if (!strcmp(image, c->game)) {
        c->saw_game = true;
        if (ajs_reported_matches(c, pid, born)) c->saw_reported = true;
    }
    return true;
}

static bool ajs_child_stop(pid_t pid, struct ajs_custody *c)
{
    int status = 0;
    pid_t reaped = waitpid(pid, &status, WNOHANG);
    if (reaped == pid) {
        fprintf(stderr, "receiver CLI: adopted child exited before identification pid=%ld\n", (long)pid);
        return false;
    }
    if (reaped != 0 || !ajs_child_identify(pid, c)) return false;
    if (kill(pid, SIGKILL) != 0 && errno != ESRCH) return false;
    for (int i = 0; i < 200; i++) {
        reaped = waitpid(pid, &status, WNOHANG);
        if (reaped == pid) return true;
        if (reaped < 0 && errno != EINTR) return false;
        platform_sleep_ms(10); /* real-clock: reap an owned CLI descendant */
    }
    return false;
}

static bool ajs_children_clean(struct ajs_custody *c)
{
    for (int pass = 0; pass < 8; pass++) {
        pid_t pids[32]; size_t n = 0; bool found = false;
        if (!ajs_children(pids, &n)) return false;
        for (size_t i = 0; i < n; i++) {
            if (pids[i] == c->display) continue;
            found = true;
            if (!ajs_child_stop(pids[i], c)) return false;
        }
        if (!found) return true;
    }
    return false;
}

static bool ajs_child_baseline(pid_t display)
{
    pid_t pids[32]; size_t n = 0;
    if (!ajs_children(pids, &n)) return false;
    for (size_t i = 0; i < n; i++) if (pids[i] != display) return false;
    return true;
}

struct ajs_env { const char *name; char *old; };

static bool ajs_env_restore(struct ajs_env env[3], size_t n)
{
    bool ok = true;
    for (size_t i = 0; i < n; i++) {
        int rc = env[i].old ? ajs_setenv(env[i].name, env[i].old)
                            : ajs_unsetenv(env[i].name);
        if (rc != 0) ok = false;
        free(env[i].old);
    }
    return ok;
}

static bool ajs_env_select_recipient(const struct ajs_env env[3], const char *home)
{
    for (size_t i = 0; i < 3; i++)
        if (ajs_setenv(env[i].name, home) != 0) return false;
    return true;
}

static bool ajs_env_enter(struct ajs_env env[3], const char *home)
{
    for (size_t i = 0; i < 3; i++) {
        const char *old = getenv(env[i].name);
        env[i].old = old ? strdup(old) : NULL;
        if (old && !env[i].old) {
            for (size_t j = 0; j < i; j++) free(env[j].old);
            return false;
        }
    }
    if (ajs_env_select_recipient(env, home)) return true;
    (void)ajs_env_restore(env, 3);
    return false;
}

struct ajs_cli_result { bool clean, saw_game, saw_reported, accepted; int rc; };

struct ajs_recovery { struct json_value original; uint32_t ready_pages, keep_pages; };

static bool ajs_recovery_pages(const struct json_value *data, bool keep, uint32_t *count)
{
    struct app_confirm *view = calloc(1, sizeof(*view));
    if (!view) return false;
    zcl_present_model_init_v1(&view->model, ZCL_PRESENT_MODEL_STATUS_CARD);
    (void)snprintf(view->model.request_id, sizeof(view->model.request_id), "received-app");
    (void)snprintf(view->model.title, sizeof(view->model.title), "%s", keep ? "Preview opened" : "Your copy is ready");
    (void)snprintf(view->model.summary, sizeof(view->model.summary), "%s", keep ?
        "Check the app before choosing Keep. Closing ends this review." :
        "Build and preview the original received snapshot, even if newer edits exist. Keep is a separate choice.");
    view->model.action_count = 4;
    app_confirm_action(&view->model.actions[0], ZCL_PRESENT_ACTION_CANCEL, "close", "Close");
    app_confirm_action(&view->model.actions[1], ZCL_PRESENT_ACTION_SELECT, "back", "Back");
    app_confirm_action(&view->model.actions[2], ZCL_PRESENT_ACTION_SELECT, "next", "Next");
    app_confirm_action(&view->model.actions[3], ZCL_PRESENT_ACTION_CONFIRM, "continue", keep ? "Keep this version" : "Build and preview");
    char why[128];
    bool ok = app_confirm_field(&view->model, "App: ", json_get_str(json_get(data, "name"))) &&
        app_confirm_field(&view->model, "Saved version: ", json_get_str(json_get(data, "version"))) &&
        app_confirm_field(&view->model, "Publisher: ", json_get_str(json_get(data, "publisher_fingerprint"))) &&
        app_confirm_field(&view->model, "Package: ", json_get_str(json_get(data, "package_root"))) &&
        app_confirm_path(&view->model, "Copy location: ", json_get_str(json_get(data, "destination"))) &&
        zcl_present_model_page_count_v1(&view->model, count, why, sizeof(why));
    free(view);
    return ok && *count > 0 && *count <= ZCL_PRESENT_MODEL_PAGES_MAX;
}

static bool ajs_recovery_snapshot(struct ajs_world *w, struct ajs_recovery *r)
{
    char copy[1400];
    int n = snprintf(copy, sizeof(copy), "%s/copies/%s", w->j.b_datadir, w->j.b_copy);
    if (n <= 0 || (size_t)n >= sizeof(copy)) return false;
    struct zcl_command_reply reply;
    zcl_command_reply_init(&reply, "zcl.test.recovery.v1");
    struct app_receive_preview *preview = NULL;
    json_set_object(&r->original);
    bool ok = app_receive_preview_create_recovered(copy, w->j.b_datadir, NULL, &preview, &reply) &&
        app_receive_preview_describe_recovered(preview, &r->original) &&
        !strcmp(json_get_str(json_get(&r->original, "package_root")), w->j.share_root) &&
        !strcmp(json_get_str(json_get(&r->original, "publisher_fingerprint")), w->j.share_fp) &&
        ajs_recovery_pages(&r->original, false, &r->ready_pages) &&
        ajs_recovery_pages(&r->original, true, &r->keep_pages);
    if (!ok) printf("  [B recovery refused: %s]\n", reply.error.code);
    app_receive_preview_close(preview);
    zcl_command_reply_free(&reply);
    return ok;
}

static bool ajs_recovery_selection(const struct ajs_world *w, const struct ajs_recovery *r)
{
    struct app_launch_env env; struct app_selection_routes routes; struct app_selection selected;
    char why[256], datadir[PATH_MAX], image[65], version[65], fork[65], parent[65], package[65];
    if (!app_launch_env_from_process(&env, why, sizeof(why)) ||
        app_selection_routes_load(env.state_dir, &routes) != APP_SELECTION_OK || routes.count != 1 ||
        app_selection_load(env.state_dir, routes.names[0], &selected) != APP_SELECTION_OK ||
        !realpath(w->j.b_datadir, datadir)) return false;
    zcl_hex_encode(selected.image, 32, image); zcl_hex_encode(selected.version, 32, version);
    zcl_hex_encode(selected.fork, 32, fork);
    zcl_hex_encode(selected.parent, 32, parent); zcl_hex_encode(selected.package, 32, package);
    return selected.revision == 1 && !strcmp(selected.copy, json_get_str(json_get(&r->original, "destination"))) &&
        !strcmp(selected.datadir, datadir) && !strcmp(image, w->j.image_b) &&
        !strcmp(version, json_get_str(json_get(&r->original, "version"))) &&
        !strcmp(fork, json_get_str(json_get(&r->original, "version"))) &&
        !strcmp(parent, json_get_str(json_get(&r->original, "release_id"))) &&
        !strcmp(package, json_get_str(json_get(&r->original, "package_root")));
}

struct ajs_ui { char driver[PATH_MAX], log[PATH_MAX], home_key[16]; };

struct ajs_menu_probe { unsigned calls, matches, index, actions; };

static bool ajs_probe_menu(void *context, const struct zcl_present_model_v1 *model,
                           const char *copy, struct zcl_present_window_event_v1 *event,
                           char *why, size_t cap)
{
    (void)copy; (void)why; (void)cap;
    struct ajs_menu_probe *probe = context;
    ++probe->calls; probe->actions = model->action_count;
    for (unsigned i = 0; i < model->action_count; ++i)
        if (!strcmp(model->actions[i].id, "home")) { ++probe->matches; probe->index = i; }
    event->struct_size = sizeof(*event); event->abi_version = ZCL_PRESENT_ABI_V1;
    event->outcome = ZCL_PRESENT_WINDOW_DISMISSED;
    return true;
}

static bool ajs_ui_key(const struct ajs_ui *ui, const char *title,
                       const char *key, bool pixels, bool replaced, unsigned timeout)
{
    bool ok = app_ui_drive(ui->driver, title, key, ui->log, pixels, replaced, timeout);
    if (!ok) fprintf(stderr, "receiver recovery: window=%s action=%s failed (log %s)\n", title, key, ui->log);
    return ok;
}

static bool ajs_ui_confirm_pages(const struct ajs_ui *ui, const char *title,
                                 uint32_t pages, unsigned first_timeout)
{
    if (!ajs_ui_key(ui, title, "--expect-count=1", false, false, first_timeout)) return false;
    for (uint32_t i = 1; i < pages; i++)
        if (!ajs_ui_key(ui, title, "--key=3", true, false, 5000)) return false;
    return ajs_ui_key(ui, title, "--key=4", false, false, 5000);
}

static bool ajs_ui_recovery_flow(const struct ajs_ui *ui, const struct ajs_recovery *r)
{
    return ajs_ui_key(ui, "My Apps", ui->home_key, false, true, 10000) &&
        ajs_ui_key(ui, "My Apps", "--key=2", false, true, 10000) &&
        ajs_ui_key(ui, "My Apps", "--key=4", false, true, 10000) &&
        ajs_ui_key(ui, "My Apps", "--key=1", false, false, 10000) &&
        ajs_ui_confirm_pages(ui, "Your copy is ready", r->ready_pages, 10000) &&
        ajs_ui_confirm_pages(ui, "Preview opened", r->keep_pages, 30000);
}

struct ajs_gui_paths {
    struct ajs_ui ui;
    char binary[1400], datadir[800], cli[PATH_MAX], game[PATH_MAX];
    char make[PATH_MAX], shell[PATH_MAX], output[PATH_MAX];
};

static bool ajs_probe_home(struct ajs_gui_paths *p)
{
    struct app_launch_env env; char why[256], dir[PATH_MAX];
    if (!app_launch_env_from_process(&env, why, sizeof(why))) return false;
    int n = snprintf(dir, sizeof(dir), "%s", p->cli);
    if (n <= 0 || (size_t)n >= sizeof(dir)) return false;
    char *slash = strrchr(dir, '/');
    if (!slash || slash == dir) return false;
    *slash = '\0';
    n = snprintf(env.bin_dir, sizeof(env.bin_dir), "%s", dir);
    if (n <= 0 || (size_t)n >= sizeof(env.bin_dir)) return false;
    struct ajs_menu_probe probe = {0}; struct zcl_command_reply reply;
    zcl_command_reply_init(&reply, "zcl.test.recovery-menu.v1");
    zcl_test_app_library_run(&env, &reply, ajs_probe_menu, &probe);
    bool ok = reply.status == ZCL_COMMAND_STATUS_PASSED && !reply.error.mutated &&
        probe.calls == 1 && probe.matches == 1 && probe.index < 4;
    printf("  [receiver initial menu: actions=%u home_action=%u probe_ok=%d]\n",
           probe.actions, probe.index + 1, ok);
    zcl_command_reply_free(&reply);
    if (!ok) return false;
    n = snprintf(p->ui.home_key, sizeof(p->ui.home_key), "--key=%u", probe.index + 1);
    return n > 0 && (size_t)n < sizeof(p->ui.home_key);
}

static bool ajs_gui_prepare(struct ajs_world *w, struct ajs_gui_paths *p)
{
    int n = snprintf(p->ui.driver, sizeof(p->ui.driver), "%s/build/bin/native_ui_driver", w->source);
    int l = snprintf(p->ui.log, sizeof(p->ui.log), "%s/recovery-driver.log", w->root);
    int o = snprintf(p->output, sizeof(p->output), "%s/recovery-cli.log", w->root);
    return n > 0 && (size_t)n < sizeof(p->ui.driver) && l > 0 && (size_t)l < sizeof(p->ui.log) &&
        o > 0 && (size_t)o < sizeof(p->output) &&
        ajs_cli_prepare(w, p->binary, sizeof(p->binary), p->datadir, sizeof(p->datadir)) &&
        realpath(p->binary, p->cli) && ajs_probe_home(p) && realpath(w->j.path_b, p->game) &&
        realpath("/usr/bin/make", p->make) && realpath("/bin/sh", p->shell);
}

struct ajs_gui_run {
    struct ajs_gui_paths paths;
    struct app_ui_child cli;
    struct sigaction old_signal;
    int prior;
    bool signal_saved, custody, started, flow, exited;
};

static bool ajs_gui_start(struct ajs_world *w, struct ajs_gui_run *g)
{
    struct ajs_gui_paths *p = &g->paths;
    if (!ajs_gui_prepare(w, p) || !ajs_child_baseline(w->xvfb)) return false;
    struct sigaction ignore = {.sa_handler = SIG_IGN};
    if (sigemptyset(&ignore.sa_mask) != 0 || sigaction(SIGPIPE, &ignore, &g->old_signal) != 0) return false;
    g->signal_saved = true;
    g->custody = prctl(PR_GET_CHILD_SUBREAPER, &g->prior) == 0 && prctl(PR_SET_CHILD_SUBREAPER, 1) == 0;
    int log = g->custody ? open(p->output, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600) : -1;
    int in = g->custody ? open("/dev/null", O_RDONLY | O_CLOEXEC) : -1;
    const char *argv[] = {p->binary, p->datadir, "app", "library", "--json", NULL};
    g->started = log >= 0 && in >= 0 && app_ui_spawn(&g->cli, argv, in, log, log);
    if (log >= 0) (void)close(log);
    if (in >= 0) (void)close(in);
    return g->started;
}

static void ajs_gui_log(const char *path)
{
    char text[4097];
    FILE *f = fopen(path, "rb");
    if (!f) return;
    size_t n = fread(text, 1, sizeof(text) - 1, f);
    text[n] = '\0';
    (void)fclose(f);
    fprintf(stderr, "receiver recovery log %s (first %zu bytes):\n%s\n", path, n, text);
}

static void ajs_gui_run_flow(struct ajs_gui_run *g, const struct ajs_recovery *r)
{
    g->flow = ajs_ui_recovery_flow(&g->paths.ui, r);
    uint32_t code = UINT32_MAX;
    g->exited = g->flow && app_ui_wait(&g->cli, 15000, &code) == PLATFORM_PROCESS_WAIT_EXITED && code == 0;
}

static bool ajs_gui_finish(struct ajs_world *w, const struct ajs_recovery *r, struct ajs_gui_run *g)
{
    struct ajs_gui_paths *p = &g->paths;
    bool stopped = app_ui_stop(&g->cli);
    struct ajs_custody c = {.display = w->xvfb, .cli = p->cli, .game = p->game, .make = p->make, .shell = p->shell};
    bool clean = g->custody && stopped && ajs_children_clean(&c) && ajs_child_baseline(w->xvfb);
    bool restored = clean && prctl(PR_SET_CHILD_SUBREAPER, g->prior) == 0;
    bool signals = !g->signal_saved || sigaction(SIGPIPE, &g->old_signal, NULL) == 0;
    bool selected = g->exited && ajs_recovery_selection(w, r);
    bool ok = g->flow && g->exited && clean && restored && signals && c.saw_game && selected;
    if (ok) printf("  [receiver GUI recovery: flow=1 exit=0 cleanup=1 selection=1 image=%s]\n", w->j.image_b);
    if (!ok) {
        fprintf(stderr, "receiver recovery: started=%d flow=%d exited=%d stopped=%d clean=%d game=%d selected=%d (logs %s, %s)\n",
                g->started, g->flow, g->exited, stopped, clean, c.saw_game, selected, p->output, p->ui.log);
        ajs_gui_log(p->output); ajs_gui_log(p->ui.log);
    }
    return ok;
}

static bool ajs_recovery_gui(struct ajs_world *w, const struct ajs_recovery *r)
{
    struct ajs_gui_run g = {.cli.pid = -1};
    if (ajs_gui_start(w, &g)) ajs_gui_run_flow(&g, r);
    return ajs_gui_finish(w, r, &g);
}

static void ajs_cli_check(struct ajs_cli_result *result, struct asf_door *run,
                          const struct asf_journey *j, size_t cap)
{
    char image[80];
    (void)asf_door_line(run, "image_sha3", image, sizeof(image));
    bool complete = cap > 1 && strlen(run->text) < cap - 1;
    bool same = !strcmp(image, j->image_b) && !strcmp(image, j->image_shared);
    result->accepted = result->rc == 0 && result->clean && result->saw_reported && same && complete;
    if (!result->accepted)
        printf("  [receiver CLI reopen: rc=%d clean=%d game=%d reported=%d same=%d complete=%d]\n%s",
               result->rc, result->clean, result->saw_game, result->saw_reported, same, complete, run->text);
}

static bool ajs_kept_fields(const struct json_value *data, const char *route, const char *version,
                            const struct asf_journey *j, const struct app_selection *selected)
{
    char package[65], record[65];
    zcl_hex_encode(selected->package, 32, package); zcl_hex_encode(selected->record, 32, record);
    const struct json_value *revision = json_get(data, "selection_revision");
    return !strcmp(json_get_str(json_get(data, "name")), route) &&
        !strcmp(json_get_str(json_get(data, "version")), version) &&
        !strcmp(json_get_str(json_get(data, "package_root")), package) &&
        !strcmp(json_get_str(json_get(data, "record_id")), record) &&
        !strcmp(json_get_str(json_get(data, "image_path")), j->path_b) &&
        revision && revision->type == JSON_INT && json_get_int(revision) == 1 &&
        !strcmp(json_get_str(json_get(data, "image_sha3")), j->image_b) &&
        !strcmp(json_get_str(json_get(data, "image_sha3")), j->image_shared);
}

static bool ajs_kept_process(const struct json_value *data, long *pid, uint64_t *token)
{
    const struct json_value *p = json_get(data, "pid");
    const char *text = json_get_str(json_get(data, "start_token"));
    char *end = NULL; errno = 0;
    unsigned long long parsed = strtoull(text, &end, 10);
    if (!text[0] || !end || *end || errno || !parsed || !p || p->type != JSON_INT ||
        json_get_int(p) <= 1 || json_get_int(p) > INT_MAX) return false;
    *pid = (long)json_get_int(p); *token = (uint64_t)parsed; return true;
}

static bool ajs_kept_receipt(const char *text, const char *route, const char *version,
                             const struct asf_journey *j, const struct app_selection *selected,
                             long *pid, uint64_t *token)
{
    struct json_value doc; json_init(&doc);
    bool ok = json_read(&doc, text, strlen(text));
    const struct json_value *data = json_get(&doc, "data"), *success = json_get(&doc, "ok");
    ok = ok && success && success->type == JSON_BOOL && json_get_bool(success) &&
        !strcmp(json_get_str(json_get(&doc, "command")), "app.open") &&
        !strcmp(json_get_str(json_get(&doc, "status")), "passed") &&
        ajs_kept_fields(data, route, version, j, selected) && ajs_kept_process(data, pid, token);
    json_free(&doc); return ok;
}

static void ajs_cli_result_finish(struct ajs_cli_result *result, struct asf_door *run,
                                  const struct asf_journey *j, size_t cap, const char *version, bool receipt)
{
    if (version) result->accepted = result->rc == 0 && result->clean && result->saw_reported && receipt;
    else ajs_cli_check(result, run, j, cap);
    if (version && !result->accepted)
        printf("  [kept CLI reopen: rc=%d clean=%d reported=%d receipt=%d]\n%s", result->rc, result->clean, result->saw_reported, receipt, run->text);
}

static bool ajs_cli_receipt(const struct asf_door *run, size_t cap, const char *route,
                            const char *version, const struct asf_journey *j,
                            const struct app_selection *selected, long *pid, uint64_t *token)
{
    if (!version) { *pid = asf_door_pid(run->text); return false; }
    return cap > 1 && strlen(run->text) < cap - 1 &&
        ajs_kept_receipt(run->text, route, version, j, selected, pid, token);
}

static bool ajs_kept_window(const struct ajs_world *w)
{
    struct ajs_ui ui;
    int d = snprintf(ui.driver, sizeof(ui.driver), "%s/build/bin/native_ui_driver", w->source);
    int l = snprintf(ui.log, sizeof(ui.log), "%s/reopen-driver.log", w->root);
    return d > 0 && (size_t)d < sizeof(ui.driver) && l > 0 && (size_t)l < sizeof(ui.log) &&
        ajs_ui_key(&ui, "SKYCOMBAT: FULL NODE FIREWALL FLYOVER", "--expect-count=1", false, false, 10000);
}

static bool ajs_kept_render(const struct ajs_world *w)
{
    char capture[sizeof(w->root) + 32], output[8192];
    int n = snprintf(capture, sizeof(capture), "--capture=%s/kept.png", w->root);
    if (n <= 0 || (size_t)n >= sizeof(capture)) return false;
    const char *argv[] = {w->j.path_b, "--qa-frames=8", capture, NULL};
    if (test_host_tool_capture(argv, output, sizeof(output), 30000) != 0) return false;
    FILE *png = fopen(capture + sizeof("--capture=") - 1, "rb");
    if (!png) return false;
    const unsigned char signature[] = {137, 'P', 'N', 'G', 13, 10, 26, 10};
    unsigned char header[sizeof(signature)];
    bool saved = fread(header, 1, sizeof(header), png) == sizeof(header) &&
        memcmp(header, signature, sizeof(header)) == 0;
    return fclose(png) == 0 && saved && strstr(output, "QA_FRAME_TIMES frames=8 ") != NULL;
}

static struct ajs_cli_result ajs_b_cli_attempt(struct ajs_world *w, size_t cap, const char *route, const char *version,
                                               const struct app_selection *selected)
{
    struct asf_journey *j = &w->j;
    struct asf_door run = {0};
    struct ajs_cli_result result = {.rc = -1};
    struct ajs_env env[3] = {{"XDG_STATE_HOME", NULL}, {"XDG_DATA_HOME", NULL},
                             {"XDG_CONFIG_HOME", NULL}};
    char binary[1400], datadir[800], cli_real[PATH_MAX], game_real[PATH_MAX];
    if (!ajs_cli_prepare(w, binary, sizeof(binary), datadir, sizeof(datadir)) ||
        !realpath(binary, cli_real) || !realpath(j->path_b, game_real) ||
        !ajs_child_baseline(w->xvfb) || !ajs_env_enter(env, j->b_home)) return result;
    int old_subreaper = 0;
    if (prctl(PR_GET_CHILD_SUBREAPER, &old_subreaper) != 0 ||
        prctl(PR_SET_CHILD_SUBREAPER, 1) != 0) {
        (void)ajs_env_restore(env, 3);
        return result;
    }
    const char *argv[] = {binary, datadir, "app", "open", route, "--yes", NULL};
    result.rc = test_host_tool_capture(argv, run.text, cap, 60000);
    long pid = 0; uint64_t token = 0;
    bool receipt = ajs_cli_receipt(&run, cap, route, version, j, selected, &pid, &token);
    receipt = receipt && ajs_kept_window(w);
    struct ajs_custody c = {.display = w->xvfb, .cli = cli_real, .game = game_real,
                            .reported = pid, .reported_token = token};
    bool clean = ajs_children_clean(&c) && ajs_child_baseline(w->xvfb);
    bool restored = clean && prctl(PR_SET_CHILD_SUBREAPER, old_subreaper) == 0;
    bool env_restored = ajs_env_restore(env, 3);
    result.clean = clean && restored && env_restored;
    result.saw_game = c.saw_game;
    result.saw_reported = c.saw_reported;
    ajs_cli_result_finish(&result, &run, j, cap, version, receipt);
    if (result.rc == 0) ++j->commands_b;
    return result;
}

static bool ajs_kept_reopen(struct ajs_world *w, const struct ajs_recovery *r)
{
    struct app_launch_env env; struct app_selection_routes routes; struct app_selection selected, after;
    char why[256];
    if (!ajs_recovery_selection(w, r) || !app_launch_env_from_process(&env, why, sizeof(why)) ||
        app_selection_routes_load(env.state_dir, &routes) != APP_SELECTION_OK || routes.count != 1 ||
        app_selection_load(env.state_dir, routes.names[0], &selected) != APP_SELECTION_OK)
        return false;
    struct ajs_cli_result opened = ajs_b_cli_attempt(w, ASF_DOOR_OUT, routes.names[0],
        json_get_str(json_get(&r->original, "version")), &selected);
    bool ok = opened.accepted && ajs_kept_render(w) && ajs_recovery_selection(w, r) &&
        app_selection_load(env.state_dir, routes.names[0], &after) == APP_SELECTION_OK &&
        !memcmp(selected.record, after.record, sizeof(selected.record));
    if (ok) printf("  [kept CLI reopen: receipt=passed selection=unchanged game=identified rendered=1 cleanup=1 image=%s]\n", w->j.image_b);
    return ok;
}

static bool ajs_absent(const char *path)
{
    struct stat st;
    return lstat(path, &st) != 0 && errno == ENOENT;
}

static bool ajs_remove_origin(const struct asf_journey *j)
{
    bool ok = !ajs_absent(j->share) && test_rm_rf_recursive(j->a_home) == 0 &&
        ajs_absent(j->a_home) && ajs_absent(j->share);
    printf("  [A HOME and original share removed=%d]\n", ok);
    return ok;
}

static int ajs_b(struct ajs_world *w)
{
    int failures = 0;
    struct ajs_env env[3] = {{"XDG_STATE_HOME", NULL}, {"XDG_DATA_HOME", NULL},
                             {"XDG_CONFIG_HOME", NULL}};
    bool env_set = false;
    struct ajs_recovery recovery = {0};
    json_init(&recovery.original);
    TEST("app journey skycombat B: receive, rebuild, play, preview, keep and reopen offline") {
        ASSERT(ajs_env_enter(env, w->j.b_home));
        env_set = true;
        ASSERT(asf_journey_receive(&w->j));
        ASSERT_EQ(asf_qa_frames(w->j.path_b), 0);
        ASSERT(ajs_gameplay(w->j.path_b));
        ASSERT(ajs_sha256(w->j.path_b, w->sha256_b) && !strcmp(w->sha256_a, w->sha256_b));
        ASSERT(ajs_b_reopen(&w->j));
        struct ajs_cli_result cli = ajs_b_cli_attempt(w, ASF_DOOR_OUT, w->j.b_copy, NULL, NULL);
        ASSERT(cli.accepted);
        struct ajs_cli_result lost = ajs_b_cli_attempt(w, 1, w->j.b_copy, NULL, NULL);
        ASSERT(lost.rc == 0 && !lost.accepted && lost.clean && lost.saw_game && !lost.saw_reported);
        ASSERT(ajs_recovery_snapshot(w, &recovery));
        ASSERT(ajs_recovery_gui(w, &recovery));
        ++w->j.commands_b;
        ASSERT(ajs_remove_origin(&w->j));
        ASSERT(ajs_kept_reopen(w, &recovery));
        PASS();
    } _test_next:;
    json_free(&recovery.original);
    if (env_set && !ajs_env_restore(env, 3)) failures++;
    return failures;
}

/* Reuse the same recipient checks for C, with a fresh HOME and datadir. */
static bool ajs_replica_init(const struct ajs_world *w, struct ajs_world *c)
{
    c->xvfb = w->xvfb;
    (void)snprintf(c->source, sizeof(c->source), "%s", w->source);
    int n = snprintf(c->root, sizeof(c->root), "%s/c", w->root);
    if (n <= 0 || (size_t)n >= sizeof(c->root)) return false;
    struct asf_journey *j = &c->j;
    (void)snprintf(j->b_home, sizeof(j->b_home), "%s", c->root);
    (void)snprintf(j->b_datadir, sizeof(j->b_datadir), "%s/datadir", c->root);
    (void)snprintf(j->share, sizeof(j->share), "%s/replica.z23share", w->j.b_home);
    (void)snprintf(j->image_shared, sizeof(j->image_shared), "%s", w->j.image_shared);
    (void)snprintf(j->share_fp, sizeof(j->share_fp), "%s", w->j.share_fp);
    (void)snprintf(j->share_root, sizeof(j->share_root), "%s", w->j.share_root);
    return mkdir(j->b_home, 0700) == 0 && mkdir(j->b_datadir, 0700) == 0;
}

/* The CLI share verbs sign a new export. My Apps' Save original file action
 * forwards A's signed bytes, and currently has no CLI verb. Drive its
 * confirmation events directly through a presenter callback. */
static bool ajs_reshare_confirm(void *ctx, const struct zcl_present_model_v1 *model,
    const struct zcl_present_window_pages_v1 *pages,
    const struct zcl_present_window_live_view_v1 *live, char *why, size_t cap)
{
    (void)ctx;
    (void)pages;
    uint32_t count = 0;
    if (strcmp(model->request_id, "library-original-file") || model->action_count != 4 ||
        strcmp(model->actions[2].id, "next") || strcmp(model->actions[3].id, "save") ||
        !zcl_present_model_page_count_v1(model, &count, why, cap)) return false;
    bool redraw = false, close = false;
    struct zcl_present_window_event_v1 event = {.outcome = ZCL_PRESENT_WINDOW_ACTION, .action_index = 2};
    for (uint32_t i = 1; i < count; ++i) {
        live->owner.update(live->owner.context, &event, false, &redraw, &close);
        if (close) return false;
    }
    event.action_index = 3;
    live->owner.update(live->owner.context, &event, false, &redraw, &close);
    return close;
}

struct ajs_reshare_choice {
    struct app_launch_env env;
    struct app_selection kept;
};

static bool ajs_reshare_current(void *ctx, struct zcl_command_reply *reply)
{
    (void)reply;
    const struct ajs_reshare_choice *choice = ctx;
    struct app_selection current;
    return app_selection_load(choice->env.state_dir, choice->kept.app, &current) == APP_SELECTION_OK &&
        current.revision == choice->kept.revision &&
        !memcmp(current.record, choice->kept.record, sizeof(current.record));
}

static bool ajs_reshare(const struct asf_journey *c, char release[65])
{
    struct ajs_reshare_choice choice;
    struct app_selection_routes routes;
    char why[256];
    if (!app_launch_env_from_process(&choice.env, why, sizeof(why)) ||
        app_selection_routes_load(choice.env.state_dir, &routes) != APP_SELECTION_OK || routes.count != 1 ||
        app_selection_load(choice.env.state_dir, routes.names[0], &choice.kept) != APP_SELECTION_OK) return false;
    zcl_hex_encode(choice.kept.parent, sizeof(choice.kept.parent), release);
    struct zcl_command_reply reply;
    zcl_command_reply_init(&reply, "zcl.test.original-file.v1");
    bool canceled = false;
    bool ok = app_original_file_run(&choice.kept, c->share, ajs_reshare_current,
        &choice, ajs_reshare_confirm, NULL, &canceled, &reply) &&
        !canceled && reply.status == ZCL_COMMAND_STATUS_PASSED && reply.error.mutated &&
        !strcmp(json_get_str(json_get(&reply.data, "share_file")), c->share);
    if (ok) printf("  [B exported the original signed release %s from its kept copy]\n", release);
    else printf("  [B reshare refused: %s %s]\n", reply.error.code, reply.error.message);
    zcl_command_reply_free(&reply);
    return ok;
}

static bool ajs_receive_input(struct asf_leaf *l, const struct asf_journey *j, const char *file)
{
    return json_push_kv_str(&l->in, "file", file) &&
        json_push_kv_str(&l->in, "datadir", j->b_datadir);
}

static bool ajs_truncate_share(const char *source, const char *damaged)
{
    FILE *in = fopen(source, "rb");
    if (!in) return false;
    char prefix[64];
    bool read = fread(prefix, 1, sizeof(prefix), in) == sizeof(prefix) && fgetc(in) != EOF;
    if (fclose(in) != 0 || !read) return false;
    FILE *out = fopen(damaged, "wb");
    if (!out) return false;
    bool written = fwrite(prefix, 1, sizeof(prefix), out) == sizeof(prefix);
    return fclose(out) == 0 && written;
}

static bool ajs_damaged_share(struct asf_journey *j)
{
    char damaged[800], copies[800];
    (void)snprintf(damaged, sizeof(damaged), "%s/truncated.z23share", j->b_home);
    (void)snprintf(copies, sizeof(copies), "%s/copies", j->b_datadir);
    if (!ajs_absent(copies) || !ajs_truncate_share(j->share, damaged)) return false;
    struct asf_leaf l;
    asf_open(&l);
    ++j->commands_b;
    bool ok = ajs_receive_input(&l, j, damaged) && asf_exec("app.receive-copy", &l) &&
        asf_refusal(&l, "BUNDLE_REFUSED") && !l.out.error.mutated && ajs_absent(copies);
    if (ok) printf("  [C refusal: truncated share BUNDLE_REFUSED; no copy created]\n");
    asf_close(&l);
    return ok;
}

static bool ajs_replica_build(struct asf_journey *j, const struct asf_leaf *l)
{
    const struct json_value *build = json_get(&l->out.data, "build");
    const struct json_value *cache = json_get(build, "cache_hit");
    const char *path = json_get_str(json_get(build, "image_path"));
    const char *copy = asf_get(l, "copy"), *image = asf_get(l, "image_sha3");
    char prefix[800];
    (void)snprintf(prefix, sizeof(prefix), "%s/", j->b_datadir);
    bool fresh = json_get_bool(json_get(build, "make_ran")) &&
        cache && cache->type == JSON_BOOL && !json_get_bool(cache);
    bool same = !strcmp(image, j->image_shared) &&
        !strcmp(image, json_get_str(json_get(build, "image_sha3")));
    if (!fresh || !same || strncmp(path, prefix, strlen(prefix)) || !copy[0] ||
        strchr(copy, '/') || strlen(path) >= sizeof(j->path_b)) {
        printf("  [C build: fresh=%d same=%d path=%s copy=%s]\n", fresh, same, path, copy);
        return false;
    }
    (void)snprintf(j->b_copy, sizeof(j->b_copy), "%s", copy);
    (void)snprintf(j->path_b, sizeof(j->path_b), "%s", path);
    (void)snprintf(j->image_b, sizeof(j->image_b), "%s", image);
    printf("  [C rebuild: make_ran=true cache_hit=false image_sha3=%s]\n", image);
    return true;
}

static bool ajs_replica_consent(struct asf_journey *j, struct asf_leaf *l, const char *release)
{
    char plan[65];
    if (strlen(asf_get(l, "plan_id")) != 64 || l->out.error.mutated ||
        strcmp(asf_get(l, "publisher_fingerprint"), j->share_fp) ||
        strcmp(asf_get(l, "package_root"), j->share_root) ||
        strcmp(asf_get(l, "release_id"), release)) return false;
    (void)snprintf(plan, sizeof(plan), "%s", asf_get(l, "plan_id"));
    zcl_command_reply_free(&l->out);
    zcl_command_reply_init(&l->out, "zcl.test.replica_receive.v1");
    ++j->commands_b;
    return json_push_kv_str(&l->in, "plan_id", plan) &&
        json_push_kv_bool(&l->in, "confirm", true) && asf_pass("app.receive-copy", l);
}

static bool ajs_replica_receive(struct asf_journey *j, const char *release)
{
    struct asf_leaf l;
    asf_open(&l);
    ++j->commands_b;
    bool ok = ajs_receive_input(&l, j, j->share) && asf_pass("app.receive-copy", &l) &&
        ajs_replica_consent(j, &l, release);
    bool stopped = asf_alive_then_stop((long)json_get_int(json_get(&l.out.data, "pid")));
    ok = ok && stopped && ajs_replica_build(j, &l);
    asf_close(&l);
    return ok;
}

static int ajs_c(struct ajs_world *w)
{
    int failures = 0;
    struct ajs_world c = {0};
    struct ajs_env env[3] = {{.name = "XDG_STATE_HOME"}, {.name = "XDG_DATA_HOME"},
                             {.name = "XDG_CONFIG_HOME"}};
    struct ajs_recovery recovery = {0};
    char release[65];
    bool env_set = false;
    json_init(&recovery.original);
    TEST("app journey skycombat C: B reshares offline; C refuses damage, rebuilds, keeps and opens") {
        ASSERT(ajs_replica_init(w, &c));
        ASSERT(ajs_env_enter(env, w->j.b_home));
        env_set = true;
        ++w->j.commands_b;
        ASSERT(ajs_reshare(&c.j, release));
        ASSERT(ajs_setenv("HOME", c.j.b_home) == 0 && chdir(c.j.b_home) == 0);
        ASSERT(ajs_env_select_recipient(env, c.j.b_home));
        ASSERT(ajs_damaged_share(&c.j));
        ASSERT(ajs_replica_receive(&c.j, release));
        ASSERT(ajs_sha256(c.j.path_b, w->sha256_c) && !strcmp(w->sha256_a, w->sha256_c));
        ASSERT(ajs_recovery_snapshot(&c, &recovery));
        ASSERT(ajs_recovery_gui(&c, &recovery));
        ++c.j.commands_b;
        ASSERT(ajs_kept_reopen(&c, &recovery));
        ASSERT(ajs_absent(w->j.a_home) && ajs_absent(w->j.share));
        PASS();
    } _test_next:;
    w->commands_c = c.j.commands_b;
    json_free(&recovery.original);
    if (env_set && !ajs_env_restore(env, 3)) failures++;
    return failures;
}

enum {
    /* Leave time for cleanup before the runner's 300-second group limit. */
    AJS_JOURNEY_TIMEOUT_MS = 240000,
    AJS_CLEANUP_TIMEOUT_MS = 5000,
};

/* Return 1 on exit, 0 on deadline, and -1 on wait error. WNOWAIT lets
 * the parent keep the group leader's PID reserved until after signaling. */
static int ajs_wait_until(pid_t pid, siginfo_t *exit, int flags, int64_t deadline)
{
    do {
        if (waitid(P_PID, (id_t)pid, exit, WEXITED | WNOHANG | flags) == 0) {
            if (exit->si_pid == pid) return 1;
        } else if (errno != EINTR) {
            return -1;
        }
        platform_sleep_ms(10); /* real-clock: poll the owned process until exit */
    } while (platform_time_monotonic_ms() < deadline); /* real-clock: cap the process wait */
    return 0;
}

static bool ajs_stop_display(pid_t pid)
{
    if (pid <= 0) return true;
    if (kill(pid, SIGTERM) != 0 && errno != ESRCH) return false;
    siginfo_t exit = {0};
    int64_t deadline = platform_time_monotonic_ms() + AJS_CLEANUP_TIMEOUT_MS; /* real-clock: bound Xvfb shutdown */
    return ajs_wait_until(pid, &exit, 0, deadline) == 1 &&
        exit.si_code == CLD_EXITED && exit.si_status == 0;
}

static int ajs_run_journey(const char *root)
{
    int failures = 0;
    int64_t started = platform_time_monotonic_ms();
    const char *xvfb = asf_xvfb_path();
    struct ajs_world w = {0};
    chain_params_select(CHAIN_MAIN);
    TEST("app journey skycombat: isolated profiles, private Xvfb, Unix sockets only") {
        ASSERT(xvfb);
        ASSERT(ajs_world_init(&w, root));
        /* Preserve /proc image inspection for the fixture's child custody. */
        ASSERT(prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) == 0);
        struct zcl_result socket_filter = os_sandbox_seccomp_local_sockets_only();
        ASSERT_RESULT_OK(socket_filter);
        ASSERT(asf_xvfb_start(xvfb, root, &w.xvfb));
        PASS();
    } _test_next:;
    if (!failures)
        failures += ajs_a(&w);
    if (!failures)
        failures += ajs_b(&w);
    if (!failures)
        failures += ajs_c(&w);
    if (!ajs_stop_display(w.xvfb)) {
        fputs("Sky Combat journey: Xvfb did not shut down cleanly\n", stderr);
        ++failures;
    }
    printf("app journey skycombat: %s wall_ms=%lld app_commands A=%d B=%d C=%d\n",
           failures ? "FAIL" : "PASS", (long long)(platform_time_monotonic_ms() - started),
           w.j.commands_a, w.j.commands_b, w.commands_c);
    printf("  image_sha256 A=%s B=%s C=%s\n", w.sha256_a, w.sha256_b, w.sha256_c);
    if (!failures)
        puts("  socket_filter=af_unix_only_all xvfb_nolisten_tcp=1"
             " reshare_mode=saved_path_callback refusal=BUNDLE_REFUSED");
    return failures;
}

static bool ajs_kill_children(void)
{
    FILE *f = ajs_open_children();
    if (!f) return false;
    /* Signal each PID as it is read so cleanup has no child count cap. */
    long pid;
    int fields;
    while ((fields = fscanf(f, "%ld", &pid)) == 1) {
        if (pid <= 1 || pid > INT_MAX) break;
        if (kill((pid_t)pid, SIGKILL) != 0 && errno != ESRCH)
            perror("Sky Combat journey kill descendant");
    }
    bool read_ok = fields == EOF && !ferror(f);
    bool close_ok = fclose(f) == 0;
    return read_ok && close_ok;
}

/* Capture and app launch helpers can create new groups or sessions. As
 * their ancestors exit, the subreaper adopts them and can reap them too. */
static bool ajs_reap_journey(void)
{
    int64_t deadline = platform_time_monotonic_ms() + AJS_CLEANUP_TIMEOUT_MS; /* real-clock: bound descendant reaping */
    do {
        siginfo_t exit = {0};
        if (waitid(P_ALL, 0, &exit, WEXITED | WNOHANG) != 0) {
            if (errno == EINTR) continue;
            return errno == ECHILD;
        }
        if (exit.si_pid != 0) continue;
        if (!ajs_kill_children()) return false;
        platform_sleep_ms(10); /* real-clock: allow killed descendants to exit */
    } while (platform_time_monotonic_ms() < deadline); /* real-clock: share one reap budget */
    return false;
}

static bool ajs_finish_group(pid_t pid)
{
    siginfo_t exit = {0};
    int64_t deadline = platform_time_monotonic_ms() + AJS_JOURNEY_TIMEOUT_MS; /* real-clock: cap the display journey */
    int done = ajs_wait_until(pid, &exit, WNOWAIT, deadline);
    if (done == 0)
        fputs("Sky Combat journey: timed out waiting for the child\n", stderr);
    else if (done < 0)
        perror("Sky Combat journey waitid");

    bool passed = done == 1 && exit.si_code == CLD_EXITED && exit.si_status == 0;
    bool stopped = kill(-pid, SIGTERM) == 0 || errno == ESRCH;
    if (!passed) {
        /* Allow Xvfb to unlink its display socket and lock on early exit. */
        platform_sleep_ms(250); /* real-clock: give Xvfb time to handle SIGTERM */
        if (kill(-pid, SIGKILL) != 0 && errno != ESRCH) stopped = false;
    }
    bool drained = ajs_reap_journey();
    if (!stopped || !drained)
        fputs("Sky Combat journey: descendant cleanup failed\n", stderr);
    return stopped && drained && passed;
}

static bool ajs_fork_journey(const char *root)
{
    (void)fflush(NULL);
    pid_t pid = fork();
    if (pid == 0) {
        if (setpgid(0, 0) != 0) {
            perror("Sky Combat journey child setpgid");
            _exit(1);
        }
        int rc = ajs_run_journey(root);
        (void)fflush(NULL);
        _exit(rc != 0);
    }
    if (pid < 0) {
        perror("Sky Combat journey fork");
        return false;
    }
    /* Both sides establish the group so the parent can signal it even if
     * the child has yet to run. The child exits if it cannot join. */
    if (setpgid(pid, pid) != 0 && errno != ESRCH)
        perror("Sky Combat journey parent setpgid");
    return ajs_finish_group(pid);
}

int test_app_journey_skycombat(void);
int test_app_journey_skycombat(void)
{
    char root[512];
    if (!test_mkdtemp(root, sizeof(root), "app_journey_skycombat")) {
        perror("Sky Combat journey temp root");
        return 1;
    }
    int prior = 0;
    bool custody = ajs_child_baseline(0) &&
        prctl(PR_GET_CHILD_SUBREAPER, &prior) == 0 &&
        prctl(PR_SET_CHILD_SUBREAPER, 1) == 0;
    if (!custody) fputs("Sky Combat journey: could not establish exclusive descendant custody\n", stderr);
    bool passed = custody && ajs_fork_journey(root);
    bool restored = !custody || prctl(PR_SET_CHILD_SUBREAPER, prior) == 0;
    if (!restored) perror("Sky Combat journey restore subreaper");
    bool removed = test_rm_rf_recursive(root) == 0;
    return passed && restored && removed ? 0 : 1;
}

#else

int test_app_journey_skycombat(void);
int test_app_journey_skycombat(void)
{
    printf("app_journey_skycombat... SKIP (Linux only: Xvfb)\n");
    return 0;
}

#endif
