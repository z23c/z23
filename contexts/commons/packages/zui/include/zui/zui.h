/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#ifndef ZUI_H
#define ZUI_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

enum {
    ZUI_MAX_NODES = 128,
    ZUI_MAX_DEPTH = 32,
    ZUI_MAX_DRAW_COMMANDS = 1024,
    ZUI_MAX_EXTENT = 1000000,
    ZUI_NONE = -1
};

enum zui_widget {
    ZUI_CONTAINER = 0,
    ZUI_LABEL,
    ZUI_BUTTON,
    ZUI_SLIDER,
    ZUI_CHECKBOX,
    ZUI_PROGRESS,
    ZUI_PANEL,
    ZUI_SCROLL_VIEW
};

enum zui_direction { ZUI_ROW = 0, ZUI_COLUMN = 1 };
enum zui_align {
    ZUI_ALIGN_START = 0,
    ZUI_ALIGN_CENTER,
    ZUI_ALIGN_END,
    ZUI_ALIGN_STRETCH
};
enum zui_justify {
    ZUI_JUSTIFY_START = 0,
    ZUI_JUSTIFY_CENTER,
    ZUI_JUSTIFY_END,
    ZUI_JUSTIFY_SPACE_BETWEEN,
    ZUI_JUSTIFY_SPACE_AROUND,
    ZUI_JUSTIFY_SPACE_EVENLY
};
enum zui_padding_side { ZUI_LEFT = 0, ZUI_TOP, ZUI_RIGHT, ZUI_BOTTOM };

enum zui_theme_kind {
    ZUI_THEME_DARK = 0,
    ZUI_THEME_LIGHT,
    ZUI_THEME_HIGH_CONTRAST
};

enum zui_key {
    ZUI_KEY_NONE = 0,
    ZUI_KEY_NEXT = 1,
    ZUI_KEY_TAB = ZUI_KEY_NEXT,
    ZUI_KEY_PREV = 2,
    ZUI_KEY_SHIFT_TAB = ZUI_KEY_PREV,
    ZUI_KEY_ACTIVATE = 3,
    ZUI_KEY_ENTER = ZUI_KEY_ACTIVATE,
    ZUI_KEY_SPACE = 4,
    ZUI_KEY_LEFT = 5,
    ZUI_KEY_RIGHT = 6,
    ZUI_KEY_UP = 7,
    ZUI_KEY_DOWN = 8,
    ZUI_KEY_HOME = 9,
    ZUI_KEY_END = 10
};

enum zui_event_kind {
    ZUI_EVENT_NONE = 0,
    ZUI_EVENT_FOCUS_CHANGED,
    ZUI_EVENT_ACTIVATE,
    ZUI_EVENT_VALUE_CHANGED,
    ZUI_EVENT_SCROLL
};

enum zui_draw_kind {
    ZUI_DRAW_RECT = 0,
    ZUI_DRAW_BORDER,
    ZUI_DRAW_TEXT_SPAN,
    ZUI_DRAW_CLIP_PUSH,
    ZUI_DRAW_CLIP_POP
};

struct zui_rect {
    float x, y, w, h;
};

struct zui_size {
    float w, h;
};

struct zui_color {
    uint8_t r, g, b, a;
};

struct zui_theme {
    struct zui_color background;
    struct zui_color panel;
    struct zui_color text;
    struct zui_color muted_text;
    struct zui_color accent;
    struct zui_color accent_text;
    struct zui_color border;
    struct zui_color focus;
    struct zui_color disabled;
    struct zui_color track;
    float border_width;
    float focus_width;
};

struct zui_node {
    enum zui_widget kind;
    enum zui_direction direction;
    enum zui_align align;
    enum zui_justify justify;
    int32_t parent;
    struct zui_rect rect;
    struct zui_size measured;
    struct zui_size content;
    float preferred_w, preferred_h;
    float min_w, min_h, max_w, max_h;
    float flex_grow, flex_basis;
    float padding[4];
    float gap;
    float value, min_value, max_value, step;
    float scroll_x, scroll_y;
    const char *text;
    uint16_t tab_order;
    uint16_t text_size;
    bool wrap;
    bool visible;
    bool enabled;
    bool focusable;
};

struct zui_tree {
    struct zui_node nodes[ZUI_MAX_NODES];
    size_t count;
};

struct zui_interaction {
    int32_t focus, hover, active;
    bool pointer_down;
};

struct zui_event {
    enum zui_event_kind kind;
    int32_t node;
    float value;
};

struct zui_draw_command {
    enum zui_draw_kind kind;
    struct zui_rect rect;
    struct zui_color color;
    float thickness;
    float text_size;
    const char *text;
    size_t text_length;
};

struct zui_draw_list {
    struct zui_draw_command *commands;
    size_t count, capacity;
    bool overflow;
};

/* Declarative single-root table; parents have lower declaration indices. */
void zui_tree_init(struct zui_tree *tree);
int32_t zui_add(struct zui_tree *tree, int32_t parent, enum zui_widget kind);
bool zui_set_text(struct zui_tree *tree, int32_t node, const char *text);

/* Bottom-up measurement followed by top-down placement. Rectangles are stored
 * in tree nodes. A zero preferred size is automatic; a zero maximum is
 * unconstrained. Padding order is left, top, right, bottom. */
bool zui_layout(struct zui_tree *tree, float viewport_w, float viewport_h);

struct zui_theme zui_theme_preset(enum zui_theme_kind kind);

/* Positive tab orders precede zero orders. Numeric ties and zero orders use
 * declaration order. Hidden or disabled ancestors exclude a focus target. */
int32_t zui_focus_next(const struct zui_tree *tree, int32_t current);
int32_t zui_focus_prev(const struct zui_tree *tree, int32_t current);

/* Hit-testing uses deepest visible draw order and includes disabled nodes.
 * Scroll-view descendants use padded content clipping. */
int32_t zui_hit_test(const struct zui_tree *tree, float x, float y);

void zui_interaction_init(struct zui_interaction *state);
struct zui_event zui_pointer_move(struct zui_tree *tree,
                                  struct zui_interaction *state, float x, float y);
struct zui_event zui_pointer_button(struct zui_tree *tree,
                                    struct zui_interaction *state,
                                    float x, float y, bool down);
struct zui_event zui_key(struct zui_tree *tree,
                         struct zui_interaction *state, enum zui_key key);
bool zui_scroll_by(struct zui_tree *tree, int32_t node, float dx, float dy);

/* Text spans borrow node bytes for the draw-list lifetime. Overflow and
 * malformed input yield an empty list. */
bool zui_draw_list_init(struct zui_draw_list *list,
                        struct zui_draw_command *storage, size_t capacity);
bool zui_build_draw_list(const struct zui_tree *tree,
                         const struct zui_interaction *state,
                         const struct zui_theme *theme,
                         struct zui_draw_list *list);

/* FNV-1a digest of tagged fields, 1/64-pixel geometry, and text bytes. */
uint64_t zui_draw_list_digest(const struct zui_draw_list *list);

#endif
