/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * Purpose: present the portable top-down pixel contract through dynamic Xlib. */
#include "window_x11.h"
#include "gui/backend_contract.h"
#include "base/safe_alloc.h"

static bool image_format(const XImage *im, struct gpar_format *fmt)
{
    if (im->bits_per_pixel < 8 || im->bits_per_pixel > 32) return false;
    if (im->bits_per_pixel % 8) return false;
    if (im->byte_order != MSBFirst && im->byte_order != LSBFirst) return false;
    if ((im->red_mask | im->green_mask | im->blue_mask) > UINT32_MAX) return false;
    *fmt = (struct gpar_format){(uint32_t)im->red_mask, (uint32_t)im->green_mask,
        (uint32_t)im->blue_mask, (uint8_t)(im->bits_per_pixel / 8),
        im->byte_order == LSBFirst, false};
    return gpar_format_valid(fmt);
}

static bool pack_rect(const struct gui_window *w, XImage *im, struct gui_rect r,
                       const struct gpar_format *fmt)
{
    if (im->bytes_per_line <= 0 || im->width != w->fb_w || im->height != w->fb_h)
        return false;
    struct gpar_layout src = {w->fb_w, w->fb_h, (size_t)w->fb_w * 4,
                               (size_t)w->fb_w * (size_t)w->fb_h * 4};
    struct gpar_layout dst = {im->width, im->height, (size_t)im->bytes_per_line,
                               (size_t)im->bytes_per_line * (size_t)im->height};
    return gpar_blit(w->fb, &src, im->data, &dst, fmt, &r, 1);
}

static bool prepare_image(struct gui_window *w, struct gpar_format *fmt)
{
    struct x11_window *x = w->be;
    if (x->image && x->image->width == w->fb_w && x->image->height == w->fb_h)
        return image_format(x->image, fmt);
    int screen = DefaultScreen(x->dpy);
    XImage *im = x->api.XCreateImage(x->dpy, DefaultVisual(x->dpy, screen),
        DefaultDepth(x->dpy, screen), ZPixmap, 0, NULL, w->fb_w, w->fb_h, 32, 0);
    if (!im) return false;
    if (image_format(im, fmt) && im->bytes_per_line >= (int)fmt->bytes_per_pixel * w->fb_w)
        im->data = zcl_calloc((size_t)w->fb_h, (size_t)im->bytes_per_line, "gui_x11_image");
    if (!im->data) {
        XDestroyImage(im);
        return false;
    }
    if (x->image) XDestroyImage(x->image);
    x->image = im;
    return true;
}

bool gui_x11_present(struct gui_window *w, const struct gui_rect *rects, size_t count)
{
    struct x11_window *x = w->be;
    struct gpar_format fmt;
    if (count && !rects) return false;
    if (!prepare_image(w, &fmt)) return false;
    struct gui_rect full = {0, 0, w->fb_w, w->fb_h};
    if (!count) { rects = &full; count = 1; }
    for (size_t i = 0; i < count; ++i) {
        struct gui_rect r = rects[i];
        if (!gui_rect_clip_frame(&r, w->fb_w, w->fb_h)) continue;
        if (!pack_rect(w, x->image, r, &fmt)) return false;
        x->api.XPutImage(x->dpy, x->win, DefaultGC(x->dpy, DefaultScreen(x->dpy)),
                         x->image, r.x, r.y, r.x, r.y, r.w, r.h);
    }
    x->api.XFlush(x->dpy);
    return true;
}

#if defined(ZCL_TESTING)
bool gui_x11_test_pack(struct gui_window *w, XImage *im, struct gui_rect r)
{
    struct gpar_format fmt;
    if (!image_format(im, &fmt)) return false;
    return pack_rect(w, im, r, &fmt);
}
#endif
