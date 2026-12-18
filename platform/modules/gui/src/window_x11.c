/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * Purpose: Linux dynamic Xlib window backend, lifecycle, error trap and wake pipe. */
#include "window_x11.h"
#include "base/safe_alloc.h"

#include <X11/cursorfont.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <locale.h>
#include <poll.h>
#include <pthread.h>
#include <unistd.h>

struct x11_loader {
    void *(*open)(const char *, int);
    void *(*symbol)(void *, const char *);
    int (*close)(void *);
};

static bool load_xlib(struct x11_window *x, const struct x11_loader *loader)
{
    x->lib = loader->open("libX11.so.6", RTLD_LOCAL | RTLD_NOW);
    if (!x->lib) x->lib = loader->open("libX11.so", RTLD_LOCAL | RTLD_NOW);
    if (!x->lib) return false;
#define GUI_NAME(name) #name,
    static const char *const names[] = { GUI_X11_FUNCTIONS(GUI_NAME) };
#undef GUI_NAME
    void *symbols[sizeof names / sizeof names[0]];
    for (size_t i = 0; i < sizeof names / sizeof names[0]; ++i) {
        symbols[i] = loader->symbol(x->lib, names[i]);
        if (!symbols[i]) {
            loader->close(x->lib);
            x->lib = NULL;
            return false;
        }
    }
    size_t i = 0;
#define GUI_BIND(name) x->api.name = GUI_FN_CAST(__typeof__(&name), symbols[i++]);
    GUI_X11_FUNCTIONS(GUI_BIND)
#undef GUI_BIND
    return true;
}

static bool fd_flags(int fd)
{
    int status = fcntl(fd, F_GETFL);
    int desc = fcntl(fd, F_GETFD);
    return status >= 0 && desc >= 0 && fcntl(fd, F_SETFL, status | O_NONBLOCK) == 0 &&
           fcntl(fd, F_SETFD, desc | FD_CLOEXEC) == 0;
}

static bool wake_pipe(struct x11_window *x)
{
    return pipe(x->wake_fd) == 0 && fd_flags(x->wake_fd[0]) && fd_flags(x->wake_fd[1]);
}

static void x11_wake(struct gui_window *w)
{
    struct x11_window *x = w->be;
    ssize_t n;
    do {
        n = write(x->wake_fd[1], "w", 1);
    } while (n < 0 && errno == EINTR);
    /* EAGAIN means the reader already has a wakeup. */
}

static void wait_fds(int connection, int wake, int32_t ms)
{
    struct pollfd fds[] = {{connection, POLLIN, 0}, {wake, POLLIN, 0}};
    if (poll(fds, 2, ms) > 0 && (fds[1].revents & POLLIN)) {
        char bytes[256];
        ssize_t n;
        do {
            n = read(wake, bytes, sizeof bytes);
        } while (n < 0 && errno == EINTR);
    }
}

/* Core autorepeat sends a release/press pair with identical server time. */
static bool repeat_release(struct x11_window *x, const XEvent *e)
{
    if (x->detectable_repeat || e->type != KeyRelease || !x->api.XPending(x->dpy)) return false;
    XEvent next;
    x->api.XPeekEvent(x->dpy, &next);
    return next.type == KeyPress && next.xkey.window == e->xkey.window &&
           next.xkey.keycode == e->xkey.keycode && next.xkey.time == e->xkey.time;
}

static void x11_wait(struct gui_window *w, int32_t ms)
{
    struct x11_window *x = w->be;
    if (!x->api.XPending(x->dpy))
        wait_fds(ConnectionNumber(x->dpy), x->wake_fd[0], ms);
    for (unsigned i = 0; i < GUI_RING_CAP && x->api.XPending(x->dpy); ++i) {
        XEvent event;
        x->api.XNextEvent(x->dpy, &event);
        if (repeat_release(x, &event) || x->api.XFilterEvent(&event, None)) continue;
        if (event.type == SelectionRequest)
            gui_x11_selection(x, &event.xselectionrequest);
        else
            gui_x11_input(w, &event);
        if (w->count) break;
    }
}

static void x11_close(struct gui_window *w)
{
    struct x11_window *x = w->be;
    if (!x) return;
    if (x->image) XDestroyImage(x->image);
    if (x->ic) x->api.XDestroyIC(x->ic);
    if (x->im) x->api.XCloseIM(x->im);
    /* Closing this private display destroys its window, pixmap and cursors. */
    if (x->dpy) x->api.XCloseDisplay(x->dpy);
    if (x->lib) dlclose(x->lib);
    for (size_t i = 0; i < 2; i++)
        if (x->wake_fd[i] >= 0) close(x->wake_fd[i]);
    free(x);
    w->be = NULL;
}

static Atom intern(struct x11_window *x, const char *name)
{
    return x->api.XInternAtom(x->dpy, name, False);
}

static void x11_title(struct gui_window *w, const char *title)
{
    struct x11_window *x = w->be;
    size_t len = strnlen(title, GUI_CLIP_CAP);
    if (len == GUI_CLIP_CAP) return;
    x->api.XStoreName(x->dpy, x->win, title);
    x->api.XChangeProperty(x->dpy, x->win, intern(x, "_NET_WM_NAME"), x->utf8,
                           8, PropModeReplace, (const unsigned char *)title, (int)len);
    x->api.XFlush(x->dpy);
}

static bool x11_fullscreen(struct gui_window *w, bool on)
{
    struct x11_window *x = w->be;
    XEvent event = {.xclient = {.type = ClientMessage, .display = x->dpy,
        .window = x->win, .message_type = intern(x, "_NET_WM_STATE"), .format = 32}};
    event.xclient.data.l[0] = on ? 1 : 0;
    event.xclient.data.l[1] = (long)intern(x, "_NET_WM_STATE_FULLSCREEN");
    event.xclient.data.l[3] = 1;
    Status ok = x->api.XSendEvent(x->dpy, DefaultRootWindow(x->dpy), False,
                                  SubstructureRedirectMask | SubstructureNotifyMask, &event);
    x->api.XFlush(x->dpy);
    return ok != 0;
}

static void x11_cursor(struct gui_window *w, enum gui_cursor c)
{
    struct x11_window *x = w->be;
    static const unsigned shapes[] = {XC_left_ptr, XC_xterm, XC_hand2, XC_watch};
    if ((unsigned)c >= sizeof shapes / sizeof shapes[0]) return;
    Cursor next = x->api.XCreateFontCursor(x->dpy, shapes[c]);
    if (!next) return;
    if (!x->hidden) x->api.XDefineCursor(x->dpy, x->win, next);
    if (x->cursor) x->api.XFreeCursor(x->dpy, x->cursor);
    x->cursor = next;
    x->api.XFlush(x->dpy);
}

static Cursor blank_cursor(struct x11_window *x)
{
    XColor black = {0};
    Pixmap mask = x->api.XCreateBitmapFromData(x->dpy, x->win, "", 1, 1);
    if (!mask) return None;
    Cursor result = x->api.XCreatePixmapCursor(x->dpy, mask, mask, &black, &black, 0, 0);
    x->api.XFreePixmap(x->dpy, mask);
    return result;
}

static bool x11_mouse(struct gui_window *w, enum gui_mouse_mode mode)
{
    struct x11_window *x = w->be;
    if (mode != GUI_MOUSE_NORMAL && mode != GUI_MOUSE_HIDDEN) return false;
    if (mode == GUI_MOUSE_HIDDEN && !x->invisible) {
        x->invisible = blank_cursor(x);
        if (!x->invisible) return false;
    }
    x->hidden = mode == GUI_MOUSE_HIDDEN;
    x->api.XDefineCursor(x->dpy, x->win, x->hidden ? x->invisible : x->cursor);
    x->api.XFlush(x->dpy);
    return true;
}

static void size_hints(struct x11_window *x, const struct gui_window *w,
                       const struct gui_window_desc *d)
{
    XSizeHints hints = {.flags = PMinSize, .min_width = w->min_w > 0 ? w->min_w : 1,
                        .min_height = w->min_h > 0 ? w->min_h : 1};
    if (!(d->flags & GUI_WINDOW_RESIZABLE)) {
        hints.flags |= PMaxSize;
        hints.max_width = hints.min_width = w->w;
        hints.max_height = hints.min_height = w->h;
    }
    x->api.XSetWMNormalHints(x->dpy, x->win, &hints);
}

static void select_events(struct x11_window *x)
{
    long mask = StructureNotifyMask | ExposureMask | KeyPressMask | KeyReleaseMask |
                ButtonPressMask | ButtonReleaseMask | PointerMotionMask | FocusChangeMask |
                PropertyChangeMask;
    Bool supported = False;
    x->detectable_repeat = x->api.XkbSetDetectableAutoRepeat(x->dpy, True, &supported) && supported;
    const char *locale = setlocale(LC_CTYPE, NULL);
    if (locale && strcmp(locale, "C") == 0) (void)setlocale(LC_CTYPE, "");
    (void)x->api.XSetLocaleModifiers("");
    x->im = x->api.XOpenIM(x->dpy, NULL, NULL, NULL);
    if (x->im) x->ic = x->api.XCreateIC(x->im, XNInputStyle, XIMPreeditNothing | XIMStatusNothing,
        XNClientWindow, x->win, XNFocusWindow, x->win, (char *)NULL);
    long im_mask = 0;
    if (x->ic && !x->api.XGetICValues(x->ic, XNFilterEvents, &im_mask, (char *)NULL))
        mask |= im_mask;
    x->api.XSelectInput(x->dpy, x->win, mask);
}

/* Xlib has a process-wide error handler. Serialize our short checked spans.
 * Errors on another connection still go to the previously installed handler.
 * A private display is used only on its owning GUI thread. */
static pthread_mutex_t trap_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t handler_lock = PTHREAD_MUTEX_INITIALIZER;
static XErrorHandler previous_handler;
static _Thread_local Display *checked_display;
static _Thread_local bool request_failed;

static int request_error(Display *dpy, XErrorEvent *error)
{
    if (dpy == checked_display) {
        request_failed = true;
        return 0;
    }
    pthread_mutex_lock(&handler_lock);
    XErrorHandler handler = previous_handler;
    pthread_mutex_unlock(&handler_lock);
    return handler ? handler(dpy, error) : 0;
}

void gui_x11_trap_begin(struct x11_window *x)
{
    pthread_mutex_lock(&trap_lock);
    x->api.XSync(x->dpy, False);
    checked_display = x->dpy;
    request_failed = false;
    pthread_mutex_lock(&handler_lock);
    previous_handler = x->api.XSetErrorHandler(request_error);
    pthread_mutex_unlock(&handler_lock);
}

bool gui_x11_trap_end(struct x11_window *x)
{
    x->api.XSync(x->dpy, False);
    x->api.XSetErrorHandler(previous_handler);
    bool failed = request_failed;
    checked_display = NULL;
    pthread_mutex_unlock(&trap_lock);
    return !failed;
}

static const char *create_window(struct gui_window *w, const struct gui_window_desc *d)
{
    struct x11_window *x = w->be;
    int screen = DefaultScreen(x->dpy);
    if (DefaultVisual(x->dpy, screen)->class != TrueColor) return "X11 requires a TrueColor visual";
    w->w = d->width < w->min_w ? w->min_w : d->width;
    w->h = d->height < w->min_h ? w->min_h : d->height;
    if (w->w > INT16_MAX || w->h > INT16_MAX) return "X11 window exceeds coordinate range";
    x->win = x->api.XCreateSimpleWindow(x->dpy, RootWindow(x->dpy, screen), 0, 0,
                                        w->w, w->h, 0, 0, 0);
    if (!x->win) return "X11 could not create the window";
    x->protocols = intern(x, "WM_PROTOCOLS");
    x->wm_delete = intern(x, "WM_DELETE_WINDOW");
    if (!x->api.XSetWMProtocols(x->dpy, x->win, &x->wm_delete, 1)) return "X11 WM protocol failure";
    x->utf8 = intern(x, "UTF8_STRING");
    x->clipboard = intern(x, "CLIPBOARD");
    x->targets = intern(x, "TARGETS");
    x->property = intern(x, "_Z23_CLIPBOARD");
    select_events(x);
    size_hints(x, w, d);
    x11_title(w, d->title_utf8 ? d->title_utf8 : "");
    if (d->flags & GUI_WINDOW_FULLSCREEN) {
        Atom full = intern(x, "_NET_WM_STATE_FULLSCREEN");
        x->api.XChangeProperty(x->dpy, x->win, intern(x, "_NET_WM_STATE"), XA_ATOM,
                               32, PropModeReplace, (unsigned char *)&full, 1);
        w->fullscreen = true;
    }
    if (!(d->flags & GUI_WINDOW_HIDDEN)) x->api.XMapWindow(x->dpy, x->win);
    x->api.XFlush(x->dpy);
    return NULL;
}

static const char *open_display(struct gui_window *w, const struct gui_window_desc *d)
{
    struct x11_window *x = w->be;
    x->dpy = x->api.XOpenDisplay(NULL);
    if (!x->dpy) return "X11 cannot open DISPLAY";
    gui_x11_trap_begin(x);
    const char *failure = create_window(w, d);
    if (!gui_x11_trap_end(x)) return "X11 server rejected window setup";
    return failure;
}

static bool x11_open(struct gui_window *w, const struct gui_window_desc *d, char *err, size_t cap)
{
    struct x11_window *x = zcl_calloc(1, sizeof *x, "gui_x11_window");
    static const struct x11_loader loader = {dlopen, dlsym, dlclose};
    const char *failure = "out of memory creating X11 window";
    w->be = x;
    if (x) {
        x->wake_fd[0] = x->wake_fd[1] = -1;
        if (!load_xlib(x, &loader)) failure = "cannot load X11 library or required symbol";
        else if (!wake_pipe(x)) failure = "cannot create X11 wake pipe";
        else failure = open_display(w, d);
    }
    if (!failure) return true;
    if (err && cap) snprintf(err, cap, "%s", failure);
    x11_close(w);
    return false;
}

const struct gui_backend_ops gui_backend_x11 = {
    .open = x11_open, .close = x11_close, .wait_native = x11_wait, .wake = x11_wake,
    .present = gui_x11_present, .clip_set = gui_x11_clip_set, .clip_get = gui_x11_clip_get,
    .set_title = x11_title, .set_cursor = x11_cursor, .set_mouse_mode = x11_mouse,
    .set_fullscreen = x11_fullscreen
};

#if defined(ZCL_TESTING)
bool gui_x11_test_load(void *(*open_fn)(const char *, int),
                       void *(*symbol_fn)(void *, const char *), int (*close_fn)(void *))
{
    const struct x11_loader loader = {open_fn, symbol_fn, close_fn};
    struct x11_window *x = zcl_calloc(1, sizeof *x, "gui_x11_test_loader");
    if (!x) return false;
    bool ok = load_xlib(x, &loader);
    if (x->lib) loader.close(x->lib);
    free(x);
    return ok;
}

bool gui_x11_test_pipe(struct x11_window *x)
{
    return wake_pipe(x);
}

void gui_x11_test_wait(int connection, int wake, int32_t ms)
{
    wait_fds(connection, wake, ms);
}
#endif
