/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: WGL context for a GL-surface window. opengl32.dll is loaded at
 * run time, from System32 only, so a CPU-only program never links or loads it. */
#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>

#include <stdio.h>
#include <string.h>

#include "base/safe_alloc.h"
#include "gui_internal.h"

typedef HGLRC (WINAPI *wgl_create_fn)(HDC);
typedef HGLRC (WINAPI *wgl_create_attribs_fn)(HDC, HGLRC, const int *);
typedef BOOL (WINAPI *wgl_delete_fn)(HGLRC);
typedef BOOL (WINAPI *wgl_make_fn)(HDC, HGLRC);
typedef HGLRC (WINAPI *wgl_current_fn)(void);
typedef PROC (WINAPI *wgl_getproc_fn)(LPCSTR);
typedef BOOL (WINAPI *wgl_swap_interval_fn)(int);

#define WGL_CONTEXT_MAJOR_VERSION_ARB 0x2091
#define WGL_CONTEXT_MINOR_VERSION_ARB 0x2092
#define WGL_CONTEXT_FLAGS_ARB 0x2094
#define WGL_CONTEXT_PROFILE_MASK_ARB 0x9126
#define WGL_CONTEXT_DEBUG_BIT_ARB 0x0001
#define WGL_CONTEXT_CORE_PROFILE_BIT_ARB 0x0001
#define WGL_CONTEXT_COMPATIBILITY_PROFILE_BIT_ARB 0x0002

struct w32gl {
    HMODULE lib;
    HWND hwnd;
    HDC dc;
    HGLRC rc;
    wgl_create_fn create;
    wgl_delete_fn del;
    wgl_make_fn make;
    wgl_current_fn current;
    wgl_getproc_fn getproc;
};

/* System32 only: a bare name would also search the current directory, where a
 * planted opengl32.dll would run inside the process. */
static HMODULE load_opengl32(void)
{
    return LoadLibraryExW(L"opengl32.dll", NULL, LOAD_LIBRARY_SEARCH_SYSTEM32);
}

bool gui_win32_gl_probe(void)
{
    HMODULE m = load_opengl32();
    if (!m) return false;
    FreeLibrary(m);
    return true;
}

static bool resolve_wgl(struct w32gl *s)
{
    s->create = GUI_FN_CAST(wgl_create_fn, GetProcAddress(s->lib, "wglCreateContext"));
    s->del = GUI_FN_CAST(wgl_delete_fn, GetProcAddress(s->lib, "wglDeleteContext"));
    s->make = GUI_FN_CAST(wgl_make_fn, GetProcAddress(s->lib, "wglMakeCurrent"));
    s->current = GUI_FN_CAST(wgl_current_fn, GetProcAddress(s->lib, "wglGetCurrentContext"));
    s->getproc = GUI_FN_CAST(wgl_getproc_fn, GetProcAddress(s->lib, "wglGetProcAddress"));
    return s->create && s->del && s->make && s->current && s->getproc;
}

static bool gl_version_at_least_32(uint8_t major, uint8_t minor)
{
    return major > 3 || (major == 3 && minor >= 2);
}

static bool fill_gl_attribs(const struct gui_gl_desc *g, int *attribs, char *err, size_t cap)
{
    uint8_t major = g->major, minor = g->minor;
    if (g->core_profile && major == 0) { major = 3; minor = 2; }
    if (g->core_profile && !gl_version_at_least_32(major, minor)) {
        gui_win32_err_last(err, cap, "OpenGL core profile requires version 3.2 or newer");
        return false;
    }
    int n = 0;
    if (major > 0) {
        attribs[n++] = WGL_CONTEXT_MAJOR_VERSION_ARB;
        attribs[n++] = (int)major;
        attribs[n++] = WGL_CONTEXT_MINOR_VERSION_ARB;
        attribs[n++] = (int)minor;
    }
    if (gl_version_at_least_32(major, minor)) {
        attribs[n++] = WGL_CONTEXT_PROFILE_MASK_ARB;
        attribs[n++] = g->core_profile ? WGL_CONTEXT_CORE_PROFILE_BIT_ARB
                                       : WGL_CONTEXT_COMPATIBILITY_PROFILE_BIT_ARB;
    }
    if (g->debug) {
        attribs[n++] = WGL_CONTEXT_FLAGS_ARB;
        attribs[n++] = WGL_CONTEXT_DEBUG_BIT_ARB;
    }
    attribs[n] = 0;
    return true;
}

static bool upgrade_gl_context(struct w32gl *s, const struct gui_gl_desc *g, char *err, size_t cap)
{
    if (!g || (g->major < 3 && !g->core_profile && !g->debug)) return true;
    PROC p = s->getproc("wglCreateContextAttribsARB");
    uintptr_t v = (uintptr_t)p;
    if (v <= 3 || v == (uintptr_t)-1) {
        if (g->major >= 3 || g->core_profile) {
            gui_win32_err_last(err, cap, "OpenGL driver lacks wglCreateContextAttribsARB");
            return false;
        }
        return true;
    }
    wgl_create_attribs_fn create_attribs = GUI_FN_CAST(wgl_create_attribs_fn, p);
    int attribs[10];
    if (!fill_gl_attribs(g, attribs, err, cap)) return false;
    HGLRC modern = create_attribs(s->dc, NULL, attribs);
    if (!modern || !s->make(s->dc, modern)) {
        if (modern) s->del(modern);
        gui_win32_err_last(err, cap, "cannot create requested OpenGL profile context");
        return false;
    }
    s->del(s->rc);
    s->rc = modern;
    return true;
}

static void init_pfd(PIXELFORMATDESCRIPTOR *pfd, const struct gui_gl_desc *g)
{
    memset(pfd, 0, sizeof(*pfd));
    pfd->nSize = sizeof(*pfd);
    pfd->nVersion = 1;
    pfd->dwFlags = PFD_DRAW_TO_WINDOW | PFD_SUPPORT_OPENGL | PFD_DOUBLEBUFFER;
    pfd->iPixelType = PFD_TYPE_RGBA;
    pfd->cColorBits = 32;
    pfd->cDepthBits = g && g->depth_bits ? g->depth_bits : 24;
    pfd->cStencilBits = g && g->stencil_bits ? g->stencil_bits : 8;
}

bool gui_win32_gl_create(struct gui_window *w, void *hwnd,
                         const struct gui_gl_desc *g, char *err, size_t cap)
{
    struct w32gl *s = zcl_calloc(1, sizeof(*s), "gui_win32_gl");
    if (!s) return false;
    s->hwnd = (HWND)hwnd;
    s->lib = load_opengl32();
    if (!s->lib) { gui_win32_err_last(err, cap, "opengl32.dll is not available"); free(s); return false; }
    if (!resolve_wgl(s)) {
        gui_win32_err_last(err, cap, "cannot resolve OpenGL entry points");
        FreeLibrary(s->lib);
        free(s);
        return false;
    }
    s->dc = GetDC(s->hwnd);
    PIXELFORMATDESCRIPTOR pfd;
    init_pfd(&pfd, g);
    int fmt = s->dc ? ChoosePixelFormat(s->dc, &pfd) : 0;
    if (!fmt || !SetPixelFormat(s->dc, fmt, &pfd)) {
        gui_win32_err_last(err, cap, "no usable OpenGL pixel format");
    } else if (!(s->rc = s->create(s->dc))) {
        gui_win32_err_last(err, cap, "cannot create an OpenGL context");
    } else if (!s->make(s->dc, s->rc)) {
        gui_win32_err_last(err, cap, "cannot make the OpenGL context current");
    } else if (upgrade_gl_context(s, g, err, cap)) {
        w->be_gl = s;
        return true;
    }
    w->be_gl = s;
    gui_win32_gl_destroy(w);
    return false;
}

void gui_win32_gl_destroy(struct gui_window *w)
{
    struct w32gl *s = (struct w32gl *)w->be_gl;
    if (!s) return;
    if (s->rc) {
        if (s->current() == s->rc) s->make(NULL, NULL);
        s->del(s->rc);
    }
    if (s->dc) ReleaseDC(s->hwnd, s->dc);
    if (s->lib) FreeLibrary(s->lib);
    free(s);
    w->be_gl = NULL;
}

bool gui_win32_gl_make_current(struct gui_window *w)
{
    struct w32gl *s = (struct w32gl *)w->be_gl;
    return s && s->rc && s->make(s->dc, s->rc);
}

bool gui_win32_gl_swap(struct gui_window *w)
{
    struct w32gl *s = (struct w32gl *)w->be_gl;
    return s && SwapBuffers(s->dc);
}

bool gui_win32_gl_interval(struct gui_window *w, int interval)
{
    wgl_swap_interval_fn f = GUI_FN_CAST(wgl_swap_interval_fn, gui_win32_gl_proc(w, "wglSwapIntervalEXT"));
    return f && f(interval);
}

void *gui_win32_gl_proc(struct gui_window *w, const char *name)
{
    struct w32gl *s = (struct w32gl *)w->be_gl;
    if (!s || !s->getproc) return NULL;
    PROC p = s->getproc(name);
    uintptr_t v = (uintptr_t)p;
    if (v > 3 && v != (uintptr_t)-1) return GUI_FN_CAST(void *, p); /* real extension entry */
    return GUI_FN_CAST(void *, GetProcAddress(s->lib, name));       /* GL 1.1 export */
}
#else
typedef int gui_window_win32_gl_not_built; /* Windows-only translation unit */
#endif
