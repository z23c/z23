/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: drive one bounded physical event into a native presentation window. */

#define _POSIX_C_SOURCE 200809L

#include <X11/Xlib.h>
#include <X11/keysym.h>
#include <X11/Xutil.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

/* The X server can destroy a window between enumeration and inspection.
 * Suppress only BadWindow for the exact in-flight discovery request. */
enum { UI_X11_GET_ATTRIBUTES = 3, UI_X11_QUERY_TREE = 15, UI_X11_GET_PROPERTY = 20 };
static struct {
    Display *display;
    Window window;
    unsigned long serial;
    unsigned char opcode;
    XErrorHandler previous;
    bool stale;
} discovery_request;

static int discovery_error(Display *display, XErrorEvent *error)
{
    if (display == discovery_request.display && error->serial == discovery_request.serial &&
        error->request_code == discovery_request.opcode && error->error_code == BadWindow &&
        error->resourceid == discovery_request.window) {
        discovery_request.stale = true; return 0;
    }
    if (discovery_request.previous) return discovery_request.previous(display, error);
    fprintf(stderr, "native_ui_driver: unexpected X error %u request %u serial %lu\n",
        error->error_code, error->request_code, error->serial);
    exit(1);
}
static void discovery_begin(Display *display, Window window, unsigned char opcode)
{
    (void)XSync(display, False);
    discovery_request.display = display; discovery_request.window = window;
    discovery_request.opcode = opcode; discovery_request.serial = NextRequest(display);
    discovery_request.stale = false;
    discovery_request.previous = XSetErrorHandler(discovery_error);
}
static bool discovery_end(Display *display)
{
    (void)XSync(display, False);
    (void)XSetErrorHandler(discovery_request.previous);
    discovery_request.display = NULL;
    return !discovery_request.stale;
}
static bool discovery_name(Display *display, Window window, char **name)
{
    discovery_begin(display, window, UI_X11_GET_PROPERTY);
    (void)XFetchName(display, window, name);
    return discovery_end(display);
}
static bool discovery_children(Display *display, Window window, Window **children, unsigned int *count)
{
    Window root = None, parent = None;
    discovery_begin(display, window, UI_X11_QUERY_TREE);
    (void)XQueryTree(display, window, &root, &parent, children, count);
    return discovery_end(display);
}
static unsigned int matching_windows(Display *display, Window window,
                                     const char *title, unsigned int depth,
                                     Window *first)
{
    unsigned int matches = 0;
    bool named = false;
    char *name = NULL;
    if (!discovery_name(display, window, &name)) {
        if (name) XFree(name);
        return 0;
    }
    if (name) {
        named = strstr(name, title) != NULL;
        XFree(name);
    }
    if (depth > 0) {
        Window *children = NULL;
        unsigned int child_count = 0;
        if (discovery_children(display, window, &children, &child_count)) {
            if (named) { if (*first == None) *first = window; matches++; }
            for (unsigned int i = 0; i < child_count; i++)
                matches += matching_windows(display, children[i], title,
                                            depth - 1u, first);
            if (children)
                XFree(children);
        } else { if (children) XFree(children); return 0; }
    } else if (named) { if (*first == None) *first = window; matches++; }
    return matches;
}

static void sleep_20ms(void)
{
    struct timespec duration = {.tv_sec = 0, .tv_nsec = 20 * 1000 * 1000};
    while (nanosleep(&duration, &duration) != 0) {}
}

static bool send_close(Display *display, Window window)
{
    Atom protocols = XInternAtom(display, "WM_PROTOCOLS", False);
    Atom close_window = XInternAtom(display, "WM_DELETE_WINDOW", False);
    if (protocols == None || close_window == None)
        return false;
    XEvent event;
    memset(&event, 0, sizeof(event));
    event.xclient.type = ClientMessage;
    event.xclient.display = display;
    event.xclient.window = window;
    event.xclient.message_type = protocols;
    event.xclient.format = 32;
    event.xclient.data.l[0] = (long)close_window;
    event.xclient.data.l[1] = CurrentTime;
    if (!XSendEvent(display, window, False, NoEventMask, &event))
        return false;
    (void)XSync(display, False);
    return true;
}

extern int XTestFakeButtonEvent(Display *, unsigned int, Bool, unsigned long);
extern int XTestFakeKeyEvent(Display *, unsigned int, Bool, unsigned long);
extern int XTestFakeMotionEvent(Display *, int, int, int, unsigned long);

static bool send_click(Display *display, Window root, Window window, int x, int y)
{
    if (window == None) return false;
    XWindowAttributes attributes;
    if (!XGetWindowAttributes(display, window, &attributes) || x < 0 || y < 0 ||
        x >= attributes.width || y >= attributes.height)
        return false;
    int root_x = 0, root_y = 0;
    Window child = None;
    if (!XTranslateCoordinates(display, window, root, x, y, &root_x, &root_y, &child))
        return false;
    XEvent event;
    memset(&event, 0, sizeof(event));
    event.xbutton.type = ButtonPress;
    event.xbutton.display = display;
    event.xbutton.window = window;
    event.xbutton.root = root;
    event.xbutton.subwindow = None;
    event.xbutton.time = CurrentTime;
    event.xbutton.x = x;
    event.xbutton.y = y;
    event.xbutton.x_root = root_x;
    event.xbutton.y_root = root_y;
    event.xbutton.same_screen = True;
    event.xbutton.button = Button1;
    XWarpPointer(display, None, window, 0, 0, 0, 0, x, y);
    (void)XSync(display, False);
    (void)XTestFakeMotionEvent(display, DefaultScreen(display), root_x, root_y, 0);
    if (XTestFakeButtonEvent(display, Button1, True, 0) &&
        XTestFakeButtonEvent(display, Button1, False, 0)) {
        (void)XSync(display, False);
        return true;
    }
    if (!XSendEvent(display, window, False, ButtonPressMask, &event))
        return false;
    event.xbutton.type = ButtonRelease;
    if (!XSendEvent(display, window, False, ButtonReleaseMask, &event))
        return false;
    (void)XSync(display, False);
    return true;
}

static bool send_key(Display *display, Window root, Window window,
                     KeySym key)
{
    KeyCode keycode = XKeysymToKeycode(display, key);
    if (keycode == 0)
        return false;
    if (XTestFakeKeyEvent(display, keycode, True, 0)) {
        bool released = XTestFakeKeyEvent(display, keycode, False, 0) != 0;
        (void)XSync(display, False);
        return released;
    }
    XEvent event;
    memset(&event, 0, sizeof(event));
    event.xkey.type = KeyPress;
    event.xkey.display = display;
    event.xkey.window = window;
    event.xkey.root = root;
    event.xkey.subwindow = None;
    event.xkey.time = CurrentTime;
    event.xkey.x = 1;
    event.xkey.y = 1;
    event.xkey.x_root = 1;
    event.xkey.y_root = 1;
    event.xkey.same_screen = True;
    event.xkey.keycode = keycode;
    if (!XSendEvent(display, window, False, KeyPressMask, &event))
        return false;
    event.xkey.type = KeyRelease;
    if (!XSendEvent(display, window, False, KeyReleaseMask, &event))
        return false;
    (void)XSync(display, False);
    return true;
}

/* This standalone driver is single-threaded. Scope the Xlib error hook to
 * one exact GetImage request, draining other requests before installing it.
 * Mapping/resize can change after GetWindowAttributes; only that request's
 * BadMatch or a destroyed drawable is a retryable missing image. All unrelated
 * errors retain policy. */
/* X11 core protocol request opcode; keep the driver on vendored Xlib headers. */
enum { UI_X11_GET_IMAGE = 73 };
static struct {
    Display *display;
    Window window;
    unsigned long serial;
    XErrorHandler previous;
    bool mismatch;
} capture_request;

static int capture_error(Display *display, XErrorEvent *error)
{
    if (display == capture_request.display &&
        error->serial == capture_request.serial &&
        error->request_code == UI_X11_GET_IMAGE &&
        (error->error_code == BadMatch ||
         (error->error_code == BadDrawable && error->resourceid == capture_request.window))) {
        capture_request.mismatch = true;
        return 0;
    }
    if (capture_request.previous)
        return capture_request.previous(display, error);
    fprintf(stderr, "native_ui_driver: unexpected X error %u request %u serial %lu\n",
            error->error_code, error->request_code, error->serial);
    exit(1);
}

static XImage *capture_drawable(Display *display, Window window,
                                const XWindowAttributes *attributes)
{
    (void)XSync(display, False);
    capture_request.display = display;
    capture_request.window = window;
    capture_request.serial = NextRequest(display);
    capture_request.mismatch = false;
    capture_request.previous = XSetErrorHandler(capture_error);
    XImage *image = XGetImage(display, window, 0, 0,
        (unsigned int)attributes->width, (unsigned int)attributes->height,
        AllPlanes, ZPixmap);
    (void)XSync(display, False);
    (void)XSetErrorHandler(capture_request.previous);
    capture_request.display = NULL;
    if (capture_request.mismatch && image) {
        XDestroyImage(image);
        image = NULL;
    }
    return image;
}

static XImage *capture_window(Display *display, Window window)
{
    XWindowAttributes attributes;
    if (window == None) return NULL;
    discovery_begin(display, window, UI_X11_GET_ATTRIBUTES);
    Status found = XGetWindowAttributes(display, window, &attributes);
    bool current = discovery_end(display);
    if (!found || !current ||
        attributes.class != InputOutput || attributes.map_state != IsViewable ||
        attributes.width <= 0 || attributes.height <= 0)
        return NULL;
    return capture_drawable(display, window, &attributes);
}

static bool image_differs(const XImage *before, const XImage *after)
{
    if (!before || !after || before->width != after->width ||
        before->height != after->height ||
        before->bytes_per_line != after->bytes_per_line)
        return false;
    size_t bytes = (size_t)before->bytes_per_line *
                   (size_t)before->height;
    return bytes > 0 && memcmp(before->data, after->data, bytes) != 0;
}

struct ui_driver_options {
    const char *title;
    const char *key;
    bool expect_count_set;
    unsigned int expected_count;
    unsigned int timeout_ms;
    bool expect_pixels_change;
    bool expect_window_replaced;
};

static int parse_unsigned_in_range(const char *text, unsigned long lowest,
                                   unsigned long highest, unsigned int *value)
{
    char *end = NULL;
    unsigned long parsed = strtoul(text, &end, 10);
    if (!end || *end || parsed < lowest || parsed > highest)
        return -1;
    *value = (unsigned int)parsed;
    return 0;
}

static int parse_ui_driver_options(int argc, char **argv,
                                   struct ui_driver_options *options)
{
    for (int i = 1; i < argc; i++) {
        if (strncmp(argv[i], "--title=", 8) == 0)
            options->title = argv[i] + 8;
        else if (strncmp(argv[i], "--key=", 6) == 0)
            options->key = argv[i] + 6;
        else if (strncmp(argv[i], "--expect-count=", 15) == 0) {
            if (parse_unsigned_in_range(argv[i] + 15, 0, 1024,
                                        &options->expected_count) != 0)
                return -1;
            options->expect_count_set = true;
        }
        else if (strncmp(argv[i], "--timeout-ms=", 13) == 0) {
            if (parse_unsigned_in_range(argv[i] + 13, 20, 30000,
                                        &options->timeout_ms) != 0)
                return -1;
        } else if (strcmp(argv[i], "--expect-pixels-change") == 0) {
            options->expect_pixels_change = true;
        } else if (strcmp(argv[i], "--expect-window-replaced") == 0) {
            options->expect_window_replaced = true;
        } else {
            return -1;
        }
    }
    return 0;
}

struct ui_driver_key_entry {
    const char *name;
    KeySym symbol;
};

static const struct ui_driver_key_entry ui_driver_key_table[] = {
    {"1", XK_1},
    {"2", XK_2},
    {"3", XK_3},
    {"4", XK_4},
    {"c", XK_c},
    {"tab", XK_Tab},
    {"enter", XK_Return},
    {"pagedown", XK_Page_Down},
    {"pageup", XK_Page_Up},
    {"left", XK_Left},
    {"right", XK_Right},
    {"up", XK_Up},
    {"down", XK_Down},
    {"escape", NoSymbol},
};

static const struct ui_driver_key_entry *find_ui_driver_key(const char *name)
{
    if (name == NULL)
        return NULL;
    size_t entries = sizeof(ui_driver_key_table) /
                     sizeof(ui_driver_key_table[0]);
    for (size_t i = 0; i < entries; i++)
        if (strcmp(name, ui_driver_key_table[i].name) == 0)
            return &ui_driver_key_table[i];
    return NULL;
}

static KeySym ui_driver_key_symbol(const char *name)
{
    const struct ui_driver_key_entry *entry = find_ui_driver_key(name);
    return entry ? entry->symbol : XK_Page_Up;
}

static bool ui_driver_options_usable(const struct ui_driver_options *options)
{
    if (!options->title || !options->title[0] ||
        (!!options->key == options->expect_count_set) ||
        ((options->expect_pixels_change || options->expect_window_replaced) && !options->key) ||
        (options->expect_pixels_change && options->expect_window_replaced))
        return false;
    return !options->key || strncmp(options->key, "click=", 6) == 0 ||
        find_ui_driver_key(options->key) != NULL;
}

static bool wait_for_replacement(Display *display, Window root, const char *title,
                                 Window original, unsigned int attempts, Window *replacement)
{
    bool destroyed = false;
    for (unsigned int i = 0; i <= attempts; ++i) {
        XEvent event;
        while (XCheckTypedWindowEvent(display, original, DestroyNotify, &event)) destroyed = true;
        Window found = None;
        unsigned int count = matching_windows(display, root, title, 4u, &found);
        if (destroyed && count == 1) {
            XImage *image = capture_window(display, found);
            if (image) { XDestroyImage(image); *replacement = found; return true; }
        }
        if (i < attempts) sleep_20ms();
    }
    return false;
}

/* Focus can race mapping or destruction after discovery. Handle only the
 * exact SetInputFocus request; all other X errors retain the prior handler. */
static struct {
    Display *display;
    Window window;
    unsigned long serial;
    XErrorHandler previous;
    bool unavailable;
} focus_request;
static int focus_error(Display *display, XErrorEvent *error)
{
    bool match = error->error_code == BadMatch &&
        (error->resourceid == None || error->resourceid == focus_request.window);
    bool gone = error->error_code == BadWindow && error->resourceid == focus_request.window;
    if (display == focus_request.display && error->serial == focus_request.serial &&
        error->request_code == 42 && (match || gone)) {
        focus_request.unavailable = true; return 0;
    }
    if (focus_request.previous) return focus_request.previous(display, error);
    fprintf(stderr, "native_ui_driver: unexpected X error %u request %u serial %lu\n",
        error->error_code, error->request_code, error->serial);
    exit(1);
}
static bool focus_window(Display *display, Window window)
{
    (void)XSync(display, False);
    focus_request.display = display; focus_request.window = window;
    focus_request.serial = NextRequest(display); focus_request.unavailable = false;
    focus_request.previous = XSetErrorHandler(focus_error);
    XSetInputFocus(display, window, RevertToParent, CurrentTime);
    (void)XSync(display, False);
    (void)XSetErrorHandler(focus_request.previous);
    focus_request.display = NULL;
    return !focus_request.unavailable;
}

static void wait_for_matching_windows(Display *display, Window root,
                                      const struct ui_driver_options *options,
                                      unsigned int attempts, Window *window,
                                      unsigned int *count, XImage **before)
{
    for (unsigned int i = 0; i <= attempts; i++) {
        *window = None;
        *count = matching_windows(display, root, options->title, 4u, window);
        if (options->expect_count_set && *count == options->expected_count)
            break;
        if (!options->expect_count_set && *window != None) {
            if (options->expect_pixels_change)
                *before = capture_window(display, *window);
            bool keyboard = options->key && strncmp(options->key, "click=", 6) != 0 &&
                ui_driver_key_symbol(options->key) != NoSymbol;
            if ((!options->expect_pixels_change || *before) &&
                (!keyboard || focus_window(display, *window))) break;
            if (*before) { XDestroyImage(*before); *before = NULL; }
            *window = None;
        }
        if (i < attempts)
            sleep_20ms();
    }
}

static bool send_window_event(Display *display, Window root, Window window,
                              bool expect_pixels_change, XImage *before,
                              KeySym key_sym)
{
    if (window == None)
        return false;
    if (expect_pixels_change && before == NULL)
        return false;
    if (key_sym == NoSymbol)
        return send_close(display, window);
    return send_key(display, root, window, key_sym);
}

static bool pixels_changed_after_send(Display *display, Window window,
                                      XImage *before, unsigned int attempts,
                                      bool sent, bool expect_pixels_change)
{
    bool changed = !expect_pixels_change;
    if (sent && expect_pixels_change) {
        for (unsigned int i = 0; i <= attempts; i++) {
            XImage *after = capture_window(display, window);
            changed = image_differs(before, after);
            if (after)
                XDestroyImage(after);
            if (changed || i == attempts)
                break;
            sleep_20ms();
        }
    }
    return changed;
}

static int usage(const char *program)
{
    fprintf(stderr,
            "usage: %s --title=<substring> "
            "(--key=1|2|3|4|c|tab|enter|left|right|up|down|pagedown|pageup|escape "
            "| --expect-count=N) "
            "[--expect-pixels-change | --expect-window-replaced] [--timeout-ms=N]\n"
            "Choose a window using part of its title, then send a key or check how many windows match.\n"
            "Use --expect-count=1 to check that exactly one matching window is present.\n",
            program);
    return 2;
}

static void report_event(const struct ui_driver_options *options, Window window, Window replacement)
{
    printf("{\"schema\":\"zcl.native_ui_physical_event.v1\","
           "\"title\":\"%s\",\"key\":\"%s\",\"window\":%lu,"
           "\"delivered\":true,\"pixels_changed\":%s",
           options->title, options->key, (unsigned long)window,
           options->expect_pixels_change ? "true" : "false");
    if (options->expect_window_replaced)
        printf(",\"replacement_window\":%lu", (unsigned long)replacement);
    puts("}");
}

static bool deliver_event(Display *display, Window root, Window window, unsigned int count,
                          const struct ui_driver_options *options, XImage *before, Window *replacement)
{
    if (options->expect_window_replaced && count == 1) {
        XSelectInput(display, window, StructureNotifyMask);
        (void)XSync(display, False);
    }
    bool click = options->key && strncmp(options->key, "click=", 6) == 0;
    int click_x = 0, click_y = 0;
    bool sent = (!options->expect_window_replaced || count == 1) &&
        (click ? sscanf(options->key + 6, "%d,%d", &click_x, &click_y) == 2 &&
                 send_click(display, root, window, click_x, click_y) :
                 send_window_event(display, root, window, options->expect_pixels_change,
                                   before, ui_driver_key_symbol(options->key)));
    unsigned int attempts = options->timeout_ms / 20u;
    bool changed = pixels_changed_after_send(display, window, before, attempts, sent,
                                             options->expect_pixels_change);
    bool replaced = !options->expect_window_replaced || (sent &&
        wait_for_replacement(display, root, options->title, window, attempts, replacement));
    return sent && changed && replaced;
}

int main(int argc, char **argv)
{
    struct ui_driver_options options = {
        .title = NULL,
        .key = NULL,
        .expect_count_set = false,
        .expected_count = 0,
        .timeout_ms = 5000,
        .expect_pixels_change = false,
    };
    if (parse_ui_driver_options(argc, argv, &options) != 0)
        return usage(argv[0]);
    if (!ui_driver_options_usable(&options))
        return usage(argv[0]);
    const char *title = options.title;
    bool expect_count_set = options.expect_count_set;
    unsigned int expected_count = options.expected_count;

    Display *display = XOpenDisplay(NULL);
    if (!display) {
        fprintf(stderr, "native_ui_driver: DISPLAY cannot be opened\n");
        return 1;
    }
    Window root = DefaultRootWindow(display);
    Window window = None;
    unsigned int count = 0;
    XImage *before = NULL;
    unsigned int attempts = options.timeout_ms / 20u;
    wait_for_matching_windows(display, root, &options, attempts, &window,
                              &count, &before);
    if (expect_count_set) {
        (void)XCloseDisplay(display);
        if (count != expected_count) {
            fprintf(stderr,
                    "native_ui_driver: expected %u matching window(s), saw %u: %s\n",
                    expected_count, count, title);
            return 1;
        }
        printf("{\"schema\":\"zcl.native_ui_window_count.v1\","
               "\"title\":\"%s\",\"count\":%u,\"matched\":true}\n",
               title, count);
        return 0;
    }
    Window replacement = None;
    bool delivered = deliver_event(display, root, window, count, &options, before, &replacement);
    if (before)
        XDestroyImage(before);
    (void)XCloseDisplay(display);
    if (!delivered) {
        fprintf(stderr,
                "native_ui_driver: window/key delivery failed or pixels did not change: %s\n",
                title);
        return 1;
    }
    report_event(&options, window, replacement);
    return 0;
}
