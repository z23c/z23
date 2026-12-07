/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * Purpose: SDK-independent geometry, input, clipboard and pixel contracts. */
#ifndef ZCL_GUI_BACKEND_CONTRACT_H
#define ZCL_GUI_BACKEND_CONTRACT_H
#include "gui/window.h"
enum gpar_native { GPAR_X11, GPAR_COCOA, GPAR_WIN32 };
struct gpar_layout {
    int32_t w, h;
    size_t pitch, bytes;
};
struct gpar_geometry {
    struct gpar_layout frame;
    float scale;
};
struct gpar_batch {
    struct gui_event events[2];
    size_t count;
};
struct gpar_click {
    uint64_t time_ns;
    int32_t x, y;
    uint8_t button;
    bool armed;
};
struct gpar_click_policy {
    uint64_t interval_ns;
    int32_t radius_x, radius_y;
};
struct gpar_format {
    uint32_t red, green, blue;
    uint8_t bytes_per_pixel;
    bool little_endian, bottom_up;
};
struct gpar_row {
    size_t src_offset, dst_offset, pixels;
    int32_t gdi_src_y; /* Single row only; rectangles use gui_dib_src_y. */
};
bool gpar_layout_valid(const struct gpar_layout *, size_t pixel_bytes);
/* Pure staging: rejected requests leave batch untouched. CPU layouts use
 * positive physical dimensions <= INT16_MAX, complete rows and finite scale.
 * Combined changes emit SCALE then RESIZE with identical final geometry. */
bool gpar_geometry_transition(const struct gpar_geometry *before, const struct gpar_geometry *after,
                              struct gpar_batch *batch);
float gpar_dpi_scale(uint32_t dpi);
/* Positions stay signed outside the client and saturate at INT32 limits. */
int32_t gpar_physical(double coordinate, float scale);
/* Copy complete scalars, replacing malformed UTF-8, with a NUL when cap > 0. */
size_t gpar_clip_copy(char *dst, size_t cap, const char *src, size_t len);
bool gpar_text_next(const char *src, size_t len, size_t *offset, struct gui_event *out);
enum gui_key gpar_lookup_key(enum gpar_native native, uint32_t symbol);
struct gui_event gpar_key_event(enum gpar_native native, uint32_t symbol, uint32_t scancode,
                                uint32_t mods, bool down, bool repeat);
uint8_t gpar_button(enum gpar_native native, uint32_t button);
bool gpar_wheel_event(enum gpar_native native, float dx, float dy, bool precise, int32_t x,
                      int32_t y, uint32_t mods, struct gui_event *out);
/* SPI_GETWHEELSCROLLLINES. 3 (and any value outside 1..12) is one notch.
 * 0xFFFFFFFF is WHEEL_PAGESCROLL: two standard notches of travel (6.0). */
float gpar_wheel_line_scale(uint32_t lines);
/* 0xRRGGBB to COLORREF 0x00BBGGRR. */
uint32_t gpar_colorref(uint32_t rgb);
uint8_t gpar_click_count(struct gpar_click *state, const struct gpar_click_policy *policy,
                         uint64_t now, int32_t x, int32_t y, uint8_t button);
bool gpar_format_valid(const struct gpar_format *format);
bool gpar_clip_dirty(struct gui_rect dirty, int32_t width, int32_t height, struct gui_rect *out);
bool gpar_dirty_row(const struct gpar_layout *src, const struct gpar_layout *dst,
                    const struct gpar_format *format, struct gui_rect dirty, int32_t row,
                    struct gpar_row *out);
bool gpar_blit(const uint32_t *pixels, const struct gpar_layout *src, void *destination,
               const struct gpar_layout *dst, const struct gpar_format *format,
               const struct gui_rect *dirty, size_t count);
#endif
