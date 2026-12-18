/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * Purpose: implement portable GUI geometry, input, text and pixel
 * normalization. */
#include "gui/backend_contract.h"
#include "gui/draw.h"
#include "base/serialize_le.h"
#include <limits.h>
#include <math.h>
#include <string.h>

static bool gpar_dimensions_valid(const struct gpar_layout *l)
{
    return l->w > 0 && l->h > 0 && l->w <= INT16_MAX && l->h <= INT16_MAX;
}
bool gpar_layout_valid(const struct gpar_layout *l, size_t pixel_bytes)
{
    if (!l || !pixel_bytes)
        return false;
    if (!gpar_dimensions_valid(l))
        return false;
    if ((size_t)l->w > SIZE_MAX / pixel_bytes)
        return false;
    if (l->pitch < (size_t)l->w * pixel_bytes)
        return false;
    if ((size_t)l->h > SIZE_MAX / l->pitch)
        return false;
    return l->bytes >= l->pitch * (size_t)l->h;
}
bool gpar_geometry_transition(const struct gpar_geometry *before, const struct gpar_geometry *after,
                              struct gpar_batch *batch)
{
    if (!before || !after || !batch)
        return false;
    if (!gpar_layout_valid(&after->frame, 4))
        return false;
    if (!isfinite(after->scale) || after->scale <= 0)
        return false;
    struct gpar_batch staged = {0};
    const enum gui_event_type types[] = {GUI_EV_SCALE, GUI_EV_RESIZE};
    const bool changes[] = {before->scale != after->scale,
                            before->frame.w != after->frame.w || before->frame.h != after->frame.h};
    for (size_t i = 0; i < 2; i++) {
        if (!changes[i])
            continue;
        staged.events[staged.count++] = (struct gui_event){
            .type = types[i], .size = {after->frame.w, after->frame.h, after->scale}};
    }
    *batch = staged;
    return true;
}
float gpar_dpi_scale(uint32_t dpi) { return dpi ? (float)dpi / 96.0f : 1.0f; }
int32_t gpar_physical(double coordinate, float scale)
{
    if (!isfinite(coordinate) || !isfinite(scale) || scale <= 0)
        return 0;
    double value = coordinate * (double)scale;
    if (value >= INT32_MAX)
        return INT32_MAX;
    if (value <= INT32_MIN)
        return INT32_MIN;
    return (int32_t)(value < 0 ? value - 0.5 : value + 0.5);
}
size_t gpar_clip_copy(char *dst, size_t cap, const char *src, size_t len)
{
    if (!dst || !cap)
        return 0;
    dst[0] = 0;
    if (!src)
        return 0;
    size_t i = 0, used = 0;
    while (i < len) {
        uint32_t cp = gui_utf8_next(src, len, &i);
        char encoded[4];
        size_t n = gui_utf8_encode(cp, encoded);
        if (n > cap - 1 - used)
            break;
        memcpy(dst + used, encoded, n);
        used += n;
    }
    dst[used] = 0;
    return used;
}
bool gpar_text_next(const char *src, size_t len, size_t *offset, struct gui_event *out)
{
    if (!src || !offset || !out || *offset >= len)
        return false;
    *out = (struct gui_event){.type = GUI_EV_TEXT, .text = {gui_utf8_next(src, len, offset)}};
    return true;
}
struct gpar_key_alias {
    uint32_t symbol;
    enum gui_key key;
};
static enum gui_key gpar_alias(const struct gpar_key_alias *rows, size_t n, uint32_t symbol)
{
    for (size_t i = 0; i < n; i++)
        if (rows[i].symbol == symbol)
            return rows[i].key;
    return GUI_KEY_NONE;
}
static enum gui_key gpar_cocoa_key(uint32_t symbol)
{
    static const struct gpar_key_alias rows[] = {
        {0, GUI_KEY_A},          {1, GUI_KEY_S},           {2, GUI_KEY_D},
        {3, GUI_KEY_F},          {4, GUI_KEY_H},           {5, GUI_KEY_G},
        {6, GUI_KEY_Z},          {7, GUI_KEY_X},           {8, GUI_KEY_C},
        {9, GUI_KEY_V},          {11, GUI_KEY_B},          {12, GUI_KEY_Q},
        {13, GUI_KEY_W},         {14, GUI_KEY_E},          {15, GUI_KEY_R},
        {16, GUI_KEY_Y},         {17, GUI_KEY_T},          {18, GUI_KEY_1},
        {19, GUI_KEY_2},         {20, GUI_KEY_3},          {21, GUI_KEY_4},
        {22, GUI_KEY_6},         {23, GUI_KEY_5},          {25, GUI_KEY_9},
        {26, GUI_KEY_7},         {28, GUI_KEY_8},          {29, GUI_KEY_0},
        {31, GUI_KEY_O},         {32, GUI_KEY_U},          {34, GUI_KEY_I},
        {35, GUI_KEY_P},         {36, GUI_KEY_ENTER},      {37, GUI_KEY_L},
        {38, GUI_KEY_J},         {40, GUI_KEY_K},          {45, GUI_KEY_N},
        {46, GUI_KEY_M},         {48, GUI_KEY_TAB},        {49, GUI_KEY_SPACE},
        {51, GUI_KEY_BACKSPACE}, {53, GUI_KEY_ESCAPE},     {76, GUI_KEY_ENTER},
        {115, GUI_KEY_HOME},     {116, GUI_KEY_PAGE_UP},   {117, GUI_KEY_DELETE},
        {119, GUI_KEY_END},      {121, GUI_KEY_PAGE_DOWN}, {123, GUI_KEY_LEFT},
        {124, GUI_KEY_RIGHT},    {125, GUI_KEY_DOWN},      {126, GUI_KEY_UP},
        {122, GUI_KEY_F1},       {120, GUI_KEY_F2},        {99, GUI_KEY_F3},
        {118, GUI_KEY_F4},       {96, GUI_KEY_F5},         {97, GUI_KEY_F6},
        {98, GUI_KEY_F7},        {100, GUI_KEY_F8},        {101, GUI_KEY_F9},
        {109, GUI_KEY_F10},      {103, GUI_KEY_F11},       {111, GUI_KEY_F12}};
    return gpar_alias(rows, sizeof rows / sizeof rows[0], symbol);
}
static enum gui_key gpar_range_key(enum gpar_native native, uint32_t symbol)
{
    static const struct {
        enum gpar_native native;
        uint32_t first, last;
        enum gui_key base;
    } ranges[] = {{GPAR_X11, 'A', 'Z', GUI_KEY_A},       {GPAR_X11, 'a', 'z', GUI_KEY_A},
                  {GPAR_X11, '0', '9', GUI_KEY_0},       {GPAR_X11, 0xffbe, 0xffc9, GUI_KEY_F1},
                  {GPAR_X11, 0xffb0, 0xffb9, GUI_KEY_0}, {GPAR_WIN32, 'A', 'Z', GUI_KEY_A},
                  {GPAR_WIN32, '0', '9', GUI_KEY_0},     {GPAR_WIN32, 0x60, 0x69, GUI_KEY_0},
                  {GPAR_WIN32, 0x70, 0x7b, GUI_KEY_F1}};
    if (native == GPAR_COCOA)
        return gpar_cocoa_key(symbol);
    for (size_t i = 0; i < sizeof ranges / sizeof ranges[0]; i++)
        if (native == ranges[i].native && symbol >= ranges[i].first && symbol <= ranges[i].last)
            return (enum gui_key)(ranges[i].base + symbol - ranges[i].first);
    return GUI_KEY_NONE;
}
enum gui_key gpar_lookup_key(enum gpar_native native, uint32_t symbol)
{
    static const struct gpar_key_alias x[] = {
        {0xff09, GUI_KEY_TAB},       {0xfe20, GUI_KEY_TAB},     {0xff89, GUI_KEY_TAB},
        {0xff0d, GUI_KEY_ENTER},     {0xff8d, GUI_KEY_ENTER},   {0xff1b, GUI_KEY_ESCAPE},
        {0xff08, GUI_KEY_BACKSPACE}, {0xffff, GUI_KEY_DELETE},  {0xff9f, GUI_KEY_DELETE},
        {0xff51, GUI_KEY_LEFT},      {0xff96, GUI_KEY_LEFT},    {0xff53, GUI_KEY_RIGHT},
        {0xff98, GUI_KEY_RIGHT},     {0xff52, GUI_KEY_UP},      {0xff97, GUI_KEY_UP},
        {0xff54, GUI_KEY_DOWN},      {0xff99, GUI_KEY_DOWN},    {0xff50, GUI_KEY_HOME},
        {0xff95, GUI_KEY_HOME},      {0xff57, GUI_KEY_END},     {0xff9c, GUI_KEY_END},
        {0xff55, GUI_KEY_PAGE_UP},   {0xff9a, GUI_KEY_PAGE_UP}, {0xff56, GUI_KEY_PAGE_DOWN},
        {0xff9b, GUI_KEY_PAGE_DOWN}, {0x20, GUI_KEY_SPACE},     {0xff80, GUI_KEY_SPACE}};
    static const struct gpar_key_alias w[] = {
        {9, GUI_KEY_TAB},        {13, GUI_KEY_ENTER}, {27, GUI_KEY_ESCAPE}, {8, GUI_KEY_BACKSPACE},
        {46, GUI_KEY_DELETE},    {37, GUI_KEY_LEFT},  {39, GUI_KEY_RIGHT},  {38, GUI_KEY_UP},
        {40, GUI_KEY_DOWN},      {36, GUI_KEY_HOME},  {35, GUI_KEY_END},    {33, GUI_KEY_PAGE_UP},
        {34, GUI_KEY_PAGE_DOWN}, {32, GUI_KEY_SPACE}};
    enum gui_key key = gpar_range_key(native, symbol);
    if (key != GUI_KEY_NONE)
        return key;
    if (native == GPAR_X11)
        return gpar_alias(x, sizeof x / sizeof x[0], symbol);
    if (native == GPAR_WIN32)
        return gpar_alias(w, sizeof w / sizeof w[0], symbol);
    return GUI_KEY_NONE;
}
struct gui_event gpar_key_event(enum gpar_native native, uint32_t symbol, uint32_t scan,
                                uint32_t mods, bool down, bool repeat)
{
    return (struct gui_event){.type = GUI_EV_KEY,
                              .mods = mods,
                              .key = {gpar_lookup_key(native, symbol), scan, down, down && repeat}};
}
uint8_t gpar_button(enum gpar_native native, uint32_t button)
{
    static const uint8_t x[] = {0, 1, 3, 2};
    static const uint8_t c[] = {1, 2, 3};
    if (native == GPAR_X11 && button < sizeof x)
        return x[button];
    if (native == GPAR_COCOA && button < sizeof c)
        return c[button];
    if (native == GPAR_WIN32 && button >= 1 && button <= 3)
        return (uint8_t)button;
    return 0;
}
bool gpar_wheel_event(enum gpar_native native, float dx, float dy, bool precise, int32_t x,
                      int32_t y, uint32_t mods, struct gui_event *out)
{
    if (!out || !isfinite(dx) || !isfinite(dy))
        return false;
    float unit = 1;
    if (native == GPAR_WIN32)
        unit = 120;
    if (native == GPAR_COCOA && precise)
        unit = 10;
    dx /= unit;
    dy /= unit;
    if (dx == 0 && dy == 0)
        return false;
    *out = (struct gui_event){.type = GUI_EV_MOUSE_WHEEL, .mods = mods, .wheel = {x, y, dx, dy}};
    return true;
}
float gpar_wheel_line_scale(uint32_t lines)
{
    if (lines == 0xffffffffu)
        return 6.0f;
    if (lines >= 1u && lines <= 12u && lines != 3u)
        return (float)lines / 3.0f;
    return 1.0f;
}
uint32_t gpar_colorref(uint32_t rgb)
{
    return ((rgb & 0xffu) << 16) | (rgb & 0xff00u) | ((rgb >> 16) & 0xffu);
}
static bool gpar_click_near(const struct gpar_click *s, const struct gpar_click_policy *p,
                            int32_t x, int32_t y)
{
    int64_t dx = (int64_t)x - s->x, dy = (int64_t)y - s->y;
    return dx >= -(int64_t)p->radius_x && dx <= p->radius_x && dy >= -(int64_t)p->radius_y &&
           dy <= p->radius_y;
}
uint8_t gpar_click_count(struct gpar_click *s, const struct gpar_click_policy *p, uint64_t now,
                         int32_t x, int32_t y, uint8_t button)
{
    if (!s || !p || !button)
        return 0;
    bool twice = false;
    if (s->armed && s->button == button && now >= s->time_ns)
        twice = now - s->time_ns <= p->interval_ns && gpar_click_near(s, p, x, y);
    *s = (struct gpar_click){now, x, y, button, !twice};
    return twice ? 2 : 1;
}
static bool gpar_mask_valid(uint32_t mask)
{
    if (!mask)
        return false;
    while (!(mask & 1))
        mask >>= 1;
    return (mask & (mask + 1)) == 0;
}
bool gpar_format_valid(const struct gpar_format *f)
{
    if (!f || f->bytes_per_pixel < 1 || f->bytes_per_pixel > 4)
        return false;
    if (!gpar_mask_valid(f->red) || !gpar_mask_valid(f->green) || !gpar_mask_valid(f->blue))
        return false;
    if ((f->red & f->green) | (f->red & f->blue) | (f->green & f->blue))
        return false;
    uint64_t limit = UINT64_C(1) << (8 * f->bytes_per_pixel);
    return (uint64_t)(f->red | f->green | f->blue) < limit;
}
static bool gpar_span(int32_t pos, int32_t length, int32_t bound, int32_t *start, int32_t *size)
{
    int64_t lo = pos, hi = (int64_t)pos + length;
    if (length <= 0)
        return false;
    if (lo < 0)
        lo = 0;
    if (hi > bound)
        hi = bound;
    if (hi <= lo)
        return false;
    *start = (int32_t)lo;
    *size = (int32_t)(hi - lo);
    return true;
}
bool gpar_clip_dirty(struct gui_rect r, int32_t w, int32_t h, struct gui_rect *out)
{
    if (!out)
        return false;
    struct gui_rect clipped;
    if (!gpar_span(r.x, r.w, w, &clipped.x, &clipped.w))
        return false;
    if (!gpar_span(r.y, r.h, h, &clipped.y, &clipped.h))
        return false;
    *out = clipped;
    return true;
}
static void gpar_row_plan(const struct gpar_layout *s, const struct gpar_layout *d,
                          const struct gpar_format *f, struct gui_rect r, int32_t row,
                          struct gpar_row *out)
{
    int32_t y = r.y + row, dy = f->bottom_up ? d->h - 1 - y : y;
    *out = (struct gpar_row){(size_t)y * s->pitch + (size_t)r.x * 4,
                             (size_t)dy * d->pitch + (size_t)r.x * f->bytes_per_pixel, (size_t)r.w,
                             s->h - 1 - y};
}
bool gpar_dirty_row(const struct gpar_layout *s, const struct gpar_layout *d,
                    const struct gpar_format *f, struct gui_rect r, int32_t row,
                    struct gpar_row *out)
{
    if (!out || !gpar_format_valid(f))
        return false;
    if (!gpar_layout_valid(s, 4) || !gpar_layout_valid(d, f->bytes_per_pixel))
        return false;
    if (s->w != d->w || s->h != d->h)
        return false;
    if (!gpar_clip_dirty(r, s->w, s->h, &r))
        return false;
    if (row < 0 || row >= r.h)
        return false;
    gpar_row_plan(s, d, f, r, row, out);
    return true;
}
static uint32_t gpar_channel(uint32_t value, uint32_t mask)
{
    unsigned shift = 0;
    while (!(mask & 1)) {
        mask >>= 1;
        shift++;
    }
    return (uint32_t)(((uint64_t)value * mask + 127) / 255) << shift;
}
static void gpar_blit_row(const unsigned char *src, unsigned char *dst, size_t n,
                          const struct gpar_format *f)
{
    for (size_t i = 0; i < n; i++) {
        uint32_t pixel;
        memcpy(&pixel, src + i * 4, 4);
        uint32_t v = gpar_channel((pixel >> 16) & 255, f->red) |
                     gpar_channel((pixel >> 8) & 255, f->green) |
                     gpar_channel(pixel & 255, f->blue);
        unsigned char packed[4];
        if (f->little_endian) zcl_write_u32_le(packed, v);
        else zcl_write_u32_be(packed, v);
        size_t offset = f->little_endian ? 0 : 4u - f->bytes_per_pixel;
        memcpy(dst + i * f->bytes_per_pixel, packed + offset, f->bytes_per_pixel);
    }
}
static void gpar_blit_rect(const unsigned char *src, const struct gpar_layout *s,
                           unsigned char *dst, const struct gpar_layout *d,
                           const struct gpar_format *f, struct gui_rect r)
{
    if (!gpar_clip_dirty(r, s->w, s->h, &r))
        return;
    for (int32_t y = 0; y < r.h; y++) {
        struct gpar_row row;
        gpar_row_plan(s, d, f, r, y, &row);
        gpar_blit_row(src + row.src_offset, dst + row.dst_offset, row.pixels, f);
    }
}
bool gpar_blit(const uint32_t *pixels, const struct gpar_layout *s, void *destination,
               const struct gpar_layout *d, const struct gpar_format *f,
               const struct gui_rect *dirty, size_t count)
{
    if (!pixels || !destination || !gpar_format_valid(f))
        return false;
    if (!gpar_layout_valid(s, 4) || !gpar_layout_valid(d, f->bytes_per_pixel))
        return false;
    if (s->w != d->w || s->h != d->h)
        return false;
    if (count && !dirty)
        return false;
    if (!count)
        gpar_blit_rect((const unsigned char *)pixels, s, destination, d, f,
                       (struct gui_rect){0, 0, s->w, s->h});
    for (size_t i = 0; i < count; i++)
        gpar_blit_rect((const unsigned char *)pixels, s, destination, d, f, dirty[i]);
    return true;
}
