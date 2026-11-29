/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0
 * Purpose: transient desktop task list using the shared task model and GUI. */
#include "gui/draw.h"
#include "gui/window.h"
#include "ztasks/ztasks.h"

#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define ROW_Y 152
#define ROW_H 36
#define VISIBLE_ROWS 8u

struct desktop {
    struct gui_window *window;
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

static void add_task(struct desktop *app)
{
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
    label(&surface, 20, 32, 22, "Tasks - temporary session", white);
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
    app->message = "Tasks are kept only until this window closes.";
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

int main(int argc, char **argv)
{
    if (argc == 2 && strcmp(argv[1], "--self-test") == 0)
        return self_test();
    if (argc != 1) {
        fprintf(stderr, "usage: %s [--self-test]\n", argv[0]);
        return 2;
    }
    struct desktop app = {0};
    if (!open_window(&app, GUI_BACKEND_AUTO))
        return 1;
    if (!draw(&app)) {
        gui_window_close(app.window);
        return 1;
    }
    while (app.running) {
        struct gui_event event;
        if (gui_window_wait(app.window, -1, &event)) {
            input_event(&app, &event);
            if (app.running && !draw(&app)) {
                gui_window_close(app.window);
                return 1;
            }
        }
    }
    gui_window_close(app.window);
    return 0;
}
