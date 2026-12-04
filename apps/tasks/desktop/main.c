/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0
 * Purpose: transient desktop task list using the shared task model and GUI. */
#include "gui/draw.h"
#include "gui/window.h"
#include "ztasks/ztasks.h"
#ifdef TASKS_DURABLE_HOST
#include "tasks_host.h"
#endif

#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#if defined(TASKS_DESKTOP_TEST) && defined(TASKS_DURABLE_HOST)
#include <errno.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
#include <stdlib.h>
#endif

#define ROW_Y 152
#define ROW_H 36
#define VISIBLE_ROWS 8u

struct desktop {
    struct gui_window *window;
#ifdef TASKS_DURABLE_HOST
    struct tasks_host *host;
    bool pending;
    bool ready;
    bool startup_failed;
    size_t submitted_len;
#endif
    struct ta_state tasks;
    struct ta_state previous;
    char input[TA_TITLE];
    size_t input_len;
    uint32_t selected;
    uint32_t first;
    bool undo_available;
    bool running;
    const char *message;
};

static void keep_selection_visible(struct desktop *app)
{
    if (!app->tasks.count) {
        app->selected = app->first = 0;
    } else {
        if (app->selected >= app->tasks.count)
            app->selected = app->tasks.count - 1;
        if (app->selected < app->first)
            app->first = app->selected;
        if (app->selected >= app->first + VISIBLE_ROWS)
            app->first = app->selected - VISIBLE_ROWS + 1;
    }
}

#ifdef TASKS_DURABLE_HOST
static bool durable_action(struct desktop *app, enum tasks_action action, uint64_t id, const char *title)
{
    if (app->pending || !tasks_host_submit(app->host, app->tasks.revision, action, id, title)) {
        app->message = "Could not start saving. Please try your change again.";
        return false;
    }
    app->pending = true;
    app->message = "Saving...";
    return true;
}

static bool durable_poll(struct desktop *app)
{
    enum tasks_action action;
    enum tasks_result result;
    struct tasks_view view;
    if (!app->pending || !tasks_host_poll(app->host, &action, &result, &view)) return false;
    app->pending = false;
    if (result == TASKS_ERROR) {
        app->message = action == TASKS_READ ? "Could not open selected storage." : "Could not save change.";
        if (action == TASKS_READ) { fprintf(stderr, "tasks: could not read selected storage\n"); app->running = false; app->startup_failed = true; }
        return true;
    }
    app->tasks = view.state;
    app->undo_available = view.can_undo;
    app->ready = true;
    if (result == TASKS_STALE) {
        app->message = "Changed elsewhere; reloaded. Review and retry.";
    } else if (action == TASKS_ADD) {
        app->selected = app->tasks.count - 1;
        size_t n = app->submitted_len <= app->input_len ? app->submitted_len : 0;
        memmove(app->input, app->input + n, app->input_len - n + 1);
        app->input_len -= n;
        app->message = "Saved. Ctrl/Cmd+Z undoes the last change.";
    } else {
        app->message = action == TASKS_READ ? "Tasks loaded from selected storage." : "Change saved.";
    }
    keep_selection_visible(app);
    return true;
}
#endif

static void add_task(struct desktop *app)
{
#ifdef TASKS_DURABLE_HOST
    if (app->host) {
        if (durable_action(app, TASKS_ADD, 0, app->input)) app->submitted_len = app->input_len;
        return;
    }
#endif
    struct ta_state before = app->tasks;
    if (!ta_add(&app->tasks, app->input)) {
        app->message = "Enter a visible title (95 characters maximum).";
        return;
    }
    app->previous = before;
    app->undo_available = true;
    app->selected = app->tasks.count - 1;
    app->input_len = 0;
    app->input[0] = '\0';
    app->message = "Added. Ctrl/Cmd+Z undoes the last change.";
    keep_selection_visible(app);
}

static void toggle_task(struct desktop *app)
{
    if (!app->tasks.count) {
        app->message = "Add a task first.";
        return;
    }
#ifdef TASKS_DURABLE_HOST
    if (app->host) {
        const struct ta_task *task = &app->tasks.tasks[app->selected];
        (void)durable_action(app, task->done ? TASKS_REOPEN : TASKS_COMPLETE, task->id, NULL);
        return;
    }
#endif
    struct ta_state before = app->tasks;
    if (!ta_toggle(&app->tasks, app->tasks.tasks[app->selected].id)) {
        app->message = "Could not change this task.";
        return;
    }
    app->previous = before;
    app->undo_available = true;
    app->message = "Changed. Ctrl/Cmd+Z undoes the last change.";
}

static void undo_task(struct desktop *app)
{
#ifdef TASKS_DURABLE_HOST
    if (app->host) {
        if (!app->undo_available) { app->message = "Nothing to undo."; return; }
        (void)durable_action(app, TASKS_UNDO, 0, NULL);
        return;
    }
#endif
    if (!app->undo_available || app->tasks.revision == UINT64_MAX ||
        app->tasks.last_write == UINT64_MAX) {
        app->message = "Nothing to undo.";
        return;
    }
    uint64_t revision = app->tasks.revision + 1;
    uint64_t write = app->tasks.last_write + 1;
    app->tasks = app->previous;
    app->tasks.revision = revision;
    app->tasks.last_write = write;
    app->undo_available = false;
    keep_selection_visible(app);
    app->message = "Last change undone.";
}

static void input_text(struct desktop *app, uint32_t codepoint)
{
    if (codepoint < 32 || codepoint > 126 || app->input_len + 1 >= sizeof(app->input))
        return;
    app->input[app->input_len++] = (char)codepoint;
    app->input[app->input_len] = '\0';
}

static void input_key(struct desktop *app, const struct gui_event *event)
{
    if (!event->key.down)
        return;
    if ((event->mods & (GUI_MOD_CTRL | GUI_MOD_SUPER)) && event->key.key == GUI_KEY_Z) {
        undo_task(app);
    } else if (event->key.key == GUI_KEY_ENTER) {
        add_task(app);
    } else if (event->key.key == GUI_KEY_BACKSPACE && app->input_len) {
        app->input[--app->input_len] = '\0';
    } else if (event->key.key == GUI_KEY_UP && app->selected > 0) {
        --app->selected;
    } else if (event->key.key == GUI_KEY_DOWN && app->selected + 1 < app->tasks.count) {
        ++app->selected;
    } else if (event->key.key == GUI_KEY_DELETE) {
        toggle_task(app);
    }
    keep_selection_visible(app);
}

static void input_event(struct desktop *app, const struct gui_event *event)
{
    if (event->type == GUI_EV_CLOSE) {
        app->running = false;
#ifdef TASKS_DURABLE_HOST
    } else if (app->host && (app->pending || !app->ready)) {
        if (event->type == GUI_EV_TEXT) input_text(app, event->text.codepoint);
        else app->message = "Save pending; actions are unavailable.";
#endif
    } else if (event->type == GUI_EV_TEXT) {
        input_text(app, event->text.codepoint);
    } else if (event->type == GUI_EV_KEY) {
        input_key(app, event);
    } else if (event->type == GUI_EV_MOUSE_BUTTON && event->button.down &&
               event->button.button == 1 && event->button.x >= 16 &&
               event->button.y >= ROW_Y) {
        uint32_t row = (uint32_t)(event->button.y - ROW_Y) / ROW_H;
        if (row < VISIBLE_ROWS && app->first + row < app->tasks.count) {
            app->selected = app->first + row;
            toggle_task(app);
        }
    }
}

static void label(struct gui_surface *surface, int x, int y, int size,
                  const char *text, uint32_t color)
{
    gui_text_draw(surface, GUI_FONT_TEXT, size, x, y, text, strlen(text), color);
}

static bool draw(struct desktop *app)
{
    struct gui_cpu_frame frame;
    if (!gui_cpu_acquire(app->window, &frame))
        return false;
    struct gui_surface surface = gui_surface_from_frame(&frame);
    uint32_t dark = gui_rgb(22, 29, 40), white = gui_rgb(240, 244, 248);
    gui_fill_rect(&surface, (struct gui_rect){0, 0, frame.width, frame.height}, dark);
#ifdef TASKS_DURABLE_HOST
    label(&surface, 20, 32, 22, app->host ? "Tasks - saved on this device" : "Tasks - temporary session", white);
#else
    label(&surface, 20, 32, 22, "Tasks - temporary session", white);
#endif
    label(&surface, 20, 57, 14, "Enter: add | Up/Down: select | Delete or click: toggle | Ctrl/Cmd+Z: undo", white);
    gui_fill_rect(&surface, (struct gui_rect){20, 72, frame.width - 40, 36}, gui_rgb(49, 61, 77));
    label(&surface, 28, 96, 16, app->input_len ? app->input : "Type a task title...", white);
    label(&surface, 20, 132, 14, app->message, gui_rgb(175, 195, 215));
    for (uint32_t n = 0; n < VISIBLE_ROWS && app->first + n < app->tasks.count; ++n) {
        uint32_t at = app->first + n;
        const struct ta_task *task = &app->tasks.tasks[at];
        int y = ROW_Y + (int)n * ROW_H;
        if (at == app->selected)
            gui_fill_rect(&surface, (struct gui_rect){16, y, frame.width - 32, ROW_H - 2}, gui_rgb(49, 61, 77));
        gui_fill_rect(&surface, (struct gui_rect){24, y + 8, 16, 16},
                      task->done ? gui_rgb(76, 198, 137) : white);
        label(&surface, 50, y + 23, 16, task->title, white);
    }
    return gui_cpu_present(app->window, NULL, 0);
}

static bool open_window(struct desktop *app, enum gui_backend_kind backend)
{
    const struct gui_window_desc desc = {
        .title_utf8 = "Tasks", .width = 720, .height = 500,
        .min_width = 480, .min_height = 420,
        .flags = GUI_WINDOW_RESIZABLE, .surface = GUI_SURFACE_CPU, .backend = backend
    };
    char error[192] = {0};
    if (!gui_window_open(&desc, &app->window, error, sizeof(error))) {
        fprintf(stderr, "tasks: %s\n", error);
        return false;
    }
    gui_window_set_text_input(app->window, true, (struct gui_rect){28, 78, 1, 20});
#ifdef TASKS_DURABLE_HOST
    app->message = app->host ? "Changes are saved in the folder you chose." :
                               "Tasks are kept only until this window closes.";
#else
    app->message = "Tasks are kept only until this window closes.";
#endif
    app->running = true;
    return true;
}

static bool inject_key(struct desktop *app, enum gui_key key, uint32_t mods)
{
    struct gui_event event = {.type = GUI_EV_KEY, .mods = mods};
    event.key.key = key;
    event.key.down = true;
    return gui_headless_inject(app->window, &event);
}

static bool drain(struct desktop *app)
{
    struct gui_event event;
    while (gui_window_wait(app->window, 0, &event))
        input_event(app, &event);
    return draw(app);
}

static uint32_t checkbox_pixel(struct desktop *app)
{
    struct gui_cpu_frame frame;
    if (!gui_cpu_acquire(app->window, &frame) || frame.width <= 26 || frame.height <= ROW_Y + 10)
        return 0;
    return frame.pixels[(ROW_Y + 10) * frame.stride_px + 26];
}

static bool enter_test_title(struct desktop *app, const char *title)
{
    for (size_t i = 0; title[i]; ++i) {
        struct gui_event event = {.type = GUI_EV_TEXT};
        event.text.codepoint = (uint32_t)(unsigned char)title[i];
        if (!gui_headless_inject(app->window, &event))
            return false;
    }
    return inject_key(app, GUI_KEY_ENTER, 0) && drain(app) &&
           app->tasks.count == 1 && strcmp(app->tasks.tasks[0].title, title) == 0;
}

static bool toggle_and_undo_test_task(struct desktop *app)
{
    uint32_t open_pixel = checkbox_pixel(app);
    struct gui_event click = {.type = GUI_EV_MOUSE_BUTTON};
    click.button.x = 28; click.button.y = ROW_Y + 10;
    click.button.button = 1; click.button.down = true;
    return gui_headless_inject(app->window, &click) && drain(app) &&
           app->tasks.tasks[0].done == 1 && checkbox_pixel(app) != open_pixel &&
           inject_key(app, GUI_KEY_Z, GUI_MOD_CTRL) && drain(app) &&
           app->tasks.tasks[0].done == 0 && checkbox_pixel(app) == open_pixel;
}

static int self_test(void)
{
    struct desktop app = {0};
    if (!open_window(&app, GUI_BACKEND_HEADLESS))
        return 1;
    bool ok = draw(&app) && enter_test_title(&app, "Buy milk") &&
              toggle_and_undo_test_task(&app) && app.tasks.revision == 3 &&
              app.tasks.last_write == 3 && gui_headless_present_count(app.window) >= 4;
    gui_window_close(app.window);
    puts(ok ? "tasks desktop self-test: PASS" : "tasks desktop self-test: FAIL");
    return ok ? 0 : 1;
}

#if defined(TASKS_DESKTOP_TEST) && defined(TASKS_DURABLE_HOST)
static bool test_wait(struct desktop *app)
{
    for (int i = 0; i < 500 && app->pending; ++i) {
        struct gui_event event;
        if (gui_window_wait(app->window, 10, &event)) input_event(app, &event);
        (void)durable_poll(app);
    }
    return !app->pending && draw(app);
}

static bool test_open(struct desktop *app, const char *directory)
{
    app->host = tasks_host_open(directory);
    if (!app->host) return false;
    app->pending = true;
    bool opened = open_window(app, GUI_BACKEND_HEADLESS);
    if (opened) gui_headless_set_hold(app->window, true);
    bool ok = opened && test_wait(app) && strstr(app->message, "loaded") != NULL;
    if (!ok) {
        if (app->window) gui_window_close(app->window);
        (void)tasks_host_close(app->host);
        app->host = NULL;
    }
    return ok;
}

static bool test_add_with_pending_text(struct desktop *app)
{
    if (app->tasks.count != 0) return false;
    const char *title = "Buy milk";
    for (size_t i = 0; title[i]; ++i) {
        struct gui_event e = {.type = GUI_EV_TEXT}; e.text.codepoint = (unsigned char)title[i];
        if (!gui_headless_inject(app->window, &e)) return false;
    }
    struct gui_event later = {.type = GUI_EV_TEXT}; later.text.codepoint = 'X';
    bool ok = inject_key(app, GUI_KEY_ENTER, 0) && gui_headless_inject(app->window, &later) &&
        drain(app) && test_wait(app) && app->tasks.count == 1 && app->tasks.revision == 1 &&
        strcmp(app->input, "X") == 0;
    app->input[0] = '\0'; app->input_len = 0;
    return ok;
}

static bool test_toggle_undo(struct desktop *app)
{
    struct gui_event click = {.type = GUI_EV_MOUSE_BUTTON};
    click.button.x = 28; click.button.y = ROW_Y + 10; click.button.button = 1; click.button.down = true;
    return gui_headless_inject(app->window, &click) && drain(app) && test_wait(app) &&
        app->tasks.tasks[0].done && inject_key(app, GUI_KEY_Z, GUI_MOD_CTRL) &&
        drain(app) && test_wait(app) && !app->tasks.tasks[0].done;
}

static bool test_external_add(struct desktop *app)
{
    if (!tasks_host_submit(app->host, app->tasks.revision, TASKS_ADD, 0, "Other")) return false;
    enum tasks_action action; enum tasks_result result; struct tasks_view view;
    bool done = false;
    for (int i = 0; i < 500 && !done; ++i) {
        struct gui_event event; (void)gui_window_wait(app->window, 10, &event);
        done = tasks_host_poll(app->host, &action, &result, &view);
    }
    return done && action == TASKS_ADD && result == TASKS_OK;
}

static bool test_conflict_refresh(struct desktop *app)
{
    memcpy(app->input, "Pending", 8); app->input_len = 7;
    return inject_key(app, GUI_KEY_ENTER, 0) && drain(app) && test_wait(app) &&
        app->tasks.revision == 4 && app->tasks.count == 2 &&
        strcmp(app->input, "Pending") == 0 && strstr(app->message, "reloaded") != NULL;
}

static bool test_close(struct desktop *app, bool ok)
{
    gui_window_close(app->window);
    return tasks_host_close(app->host) && ok;
}

static int durable_test_create(const char *directory)
{
    struct desktop app = {0};
    if (!test_open(&app, directory)) return 1;
    bool ok = test_add_with_pending_text(&app) && test_toggle_undo(&app) &&
              test_external_add(&app) && test_conflict_refresh(&app);
    ok = test_close(&app, ok);
    puts(ok ? "durable write/conflict: PASS" : "durable write/conflict: FAIL");
    return ok ? 0 : 1;
}

static bool test_reopened_undo(struct desktop *app)
{
    return app->tasks.count == 2 && app->tasks.revision == 4 && app->undo_available &&
        inject_key(app, GUI_KEY_Z, GUI_MOD_CTRL) && drain(app) && test_wait(app) &&
        app->tasks.count == 1 && app->tasks.revision == 5;
}

static bool test_invalid_title(struct desktop *app)
{
    return inject_key(app, GUI_KEY_ENTER, 0) && drain(app) && test_wait(app) &&
        app->tasks.revision == 5 && strstr(app->message, "Could not save") != NULL;
}

static int durable_test_reopen(const char *directory)
{
    struct desktop app = {0};
    if (!test_open(&app, directory)) return 1;
    bool ok = test_reopened_undo(&app) && test_invalid_title(&app);
    ok = test_close(&app, ok);
    puts(ok ? "durable reopen/undo/refusal: PASS" : "durable reopen/undo/refusal: FAIL");
    return ok ? 0 : 1;
}
static bool durable_test_phase(const char *directory, int phase)
{
    pid_t child = fork();
    if (child < 0) return false;
    if (!child) {
        if (phase == 2) {
            char missing[4096];
            (void)snprintf(missing, sizeof(missing), "%s/missing/child", directory);
            struct desktop app = {0};
            bool opened = test_open(&app, missing);
            _exit(!opened && app.startup_failed ? 0 : 1);
        }
        _exit(phase ? durable_test_reopen(directory) : durable_test_create(directory));
    }
    int status;
    return waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 0;
}

static bool durable_test_remove(const char *directory)
{
    char path[4096];
    static const char *const files[] = { "resident.db-wal", "resident.db-shm", "resident.db" };
    bool ok = true;
    for (size_t i = 0; i < sizeof(files)/sizeof(files[0]); ++i) {
        (void)snprintf(path, sizeof(path), "%s/zcode/%s", directory, files[i]);
        if (unlink(path) && errno != ENOENT) ok = false;
    }
    (void)snprintf(path, sizeof(path), "%s/zcode", directory);
    if (rmdir(path) && errno != ENOENT) ok = false;
    return rmdir(directory) == 0 && ok;
}

static int durable_test_run(void)
{
    char directory[] = "/tmp/z23-tasks-desktop-test.XXXXXX";
    if (!mkdtemp(directory)) return 1;
    bool ok = true;
    for (int phase = 0; phase < 3 && ok; ++phase) ok = durable_test_phase(directory, phase);
    ok = durable_test_remove(directory) && ok;
    puts(ok ? "durable GUI worker and reopen: PASS" : "durable GUI worker and reopen: FAIL");
    return ok ? 0 : 1;
}
#endif

static int desktop_arguments(struct desktop *app, int argc, char **argv)
{
#ifdef TASKS_DURABLE_HOST
    if (argc == 3 && strcmp(argv[1], "--data-dir") == 0) {
        app->host = tasks_host_open(argv[2]);
        if (!app->host) {
            fprintf(stderr, "tasks: cannot open your tasks folder. Check that its path is absolute and you have permission to use it.\n");
            return 1;
        }
        app->pending = true;
        return 0;
    }
#else
    (void)app;
#endif
    if (argc == 1) return 0;
#ifdef TASKS_DURABLE_HOST
    fprintf(stderr, "usage: %s [--self-test | --data-dir ABSOLUTE]\n", argv[0]);
#else
    fprintf(stderr, "usage: %s [--self-test]\n", argv[0]);
#endif
    return 2;
}

static bool desktop_events(struct desktop *app)
{
    while (app->running) {
        struct gui_event event;
#ifdef TASKS_DURABLE_HOST
        if (app->host && durable_poll(app) && !draw(app)) return false;
        if (!app->running) break;
        int timeout = app->host && app->pending ? 50 : -1;
#else
        int timeout = -1;
#endif
        if (gui_window_wait(app->window, timeout, &event)) {
            input_event(app, &event);
            if (app->running && !draw(app)) return false;
        }
    }
    return true;
}

static int desktop_run(struct desktop *app)
{
    if (!open_window(app, GUI_BACKEND_AUTO)) {
#ifdef TASKS_DURABLE_HOST
        if (app->host) (void)tasks_host_close(app->host);
#endif
        return 1;
    }
    bool ok = draw(app) && desktop_events(app);
    gui_window_close(app->window);
#ifdef TASKS_DURABLE_HOST
    if (!ok) {
        if (app->host) (void)tasks_host_close(app->host);
        return 1;
    }
    if (app->host && !tasks_host_close(app->host)) return 1;
    if (app->startup_failed) return 1;
#endif
    return ok ? 0 : 1;
}

int main(int argc, char **argv)
{
    if (argc == 2 && strcmp(argv[1], "--self-test") == 0)
        return self_test();
#if defined(TASKS_DESKTOP_TEST) && defined(TASKS_DURABLE_HOST)
    if (argc == 2 && strcmp(argv[1], "--worker-self-test") == 0) return durable_test_run();
#endif
    struct desktop app = {0};
    int result = desktop_arguments(&app, argc, argv);
    return result ? result : desktop_run(&app);
}
