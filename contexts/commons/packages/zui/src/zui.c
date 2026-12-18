/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zui/zui.h"

#include <math.h>
#include <string.h>

enum { ZUI_DEFAULT_TEXT_SIZE = 16, ZUI_DIGEST_SCALE = 64 };

static bool container_kind(enum zui_widget kind) {
    return kind == ZUI_CONTAINER || kind == ZUI_PANEL || kind == ZUI_SCROLL_VIEW;
}

static bool valid_kind(enum zui_widget kind) { return kind >= ZUI_CONTAINER && kind <= ZUI_SCROLL_VIEW; }

static bool valid_enums(const struct zui_node* node) {
    return node->direction == ZUI_ROW || node->direction == ZUI_COLUMN;
}

static bool valid_align_justify(const struct zui_node* node) {
    return node->align >= ZUI_ALIGN_START && node->align <= ZUI_ALIGN_STRETCH && node->justify >= ZUI_JUSTIFY_START &&
           node->justify <= ZUI_JUSTIFY_SPACE_EVENLY;
}

static bool valid_extent(float value) { return isfinite(value) && value >= 0.f && value <= (float)ZUI_MAX_EXTENT; }

static bool valid_padding(const struct zui_node* node) {
    for (size_t i = 0; i < 4; ++i)
        if (!valid_extent(node->padding[i])) return false;
    return true;
}

static bool valid_dimensions(const struct zui_node* node) {
    if (!valid_extent(node->preferred_w) || !valid_extent(node->preferred_h) || !valid_extent(node->min_w) ||
        !valid_extent(node->min_h) || !valid_extent(node->max_w) || !valid_extent(node->max_h) ||
        !valid_extent(node->flex_grow) || !valid_extent(node->flex_basis) || !valid_extent(node->gap))
        return false;
    if (node->max_w > 0.f && node->min_w > node->max_w) return false;
    if (node->max_h > 0.f && node->min_h > node->max_h) return false;
    return valid_padding(node);
}

static bool valid_scalar(float value) { return isfinite(value) && fabsf(value) <= (float)ZUI_MAX_EXTENT; }

static bool valid_values(const struct zui_node* node) {
    if (!valid_scalar(node->value) || !valid_scalar(node->min_value) || !valid_scalar(node->max_value) ||
        !valid_extent(node->step))
        return false;
    if (node->min_value > node->max_value) return false;
    return valid_extent(node->scroll_x) && valid_extent(node->scroll_y);
}

static bool valid_node(const struct zui_node* node) {
    if (!valid_kind(node->kind) || !valid_enums(node) || !valid_align_justify(node) || !valid_dimensions(node) ||
        !valid_values(node))
        return false;
    return node->text && node->text_size > 0 && node->text_size <= 64;
}

static size_t node_depth(const struct zui_tree* tree, size_t index) {
    size_t depth = 1;
    int32_t parent = tree->nodes[index].parent;
    while (parent != ZUI_NONE && depth <= ZUI_MAX_DEPTH + 1) {
        if (parent < 0 || (size_t)parent >= index) return ZUI_MAX_DEPTH + 1;
        index = (size_t)parent;
        parent = tree->nodes[index].parent;
        ++depth;
    }
    return depth;
}

static bool validate_tree(const struct zui_tree* tree) {
    if (!tree || tree->count == 0 || tree->count > ZUI_MAX_NODES) return false;
    if (tree->nodes[0].parent != ZUI_NONE) return false;
    for (size_t i = 0; i < tree->count; ++i) {
        const struct zui_node* node = &tree->nodes[i];
        if (!valid_node(node) || node_depth(tree, i) > ZUI_MAX_DEPTH) return false;
        if (i == 0) continue;
        if (node->parent < 0 || (size_t)node->parent >= i) return false;
        if (!container_kind(tree->nodes[node->parent].kind)) return false;
    }
    return true;
}

void zui_tree_init(struct zui_tree* tree) {
    if (tree) memset(tree, 0, sizeof(*tree));
}

int32_t zui_add(struct zui_tree* tree, int32_t parent, enum zui_widget kind) {
    if (!tree || tree->count >= ZUI_MAX_NODES || !valid_kind(kind)) return ZUI_NONE;
    if (tree->count == 0 && parent != ZUI_NONE) return ZUI_NONE;
    if (tree->count > 0 && (parent < 0 || (size_t)parent >= tree->count || !container_kind(tree->nodes[parent].kind)))
        return ZUI_NONE;
    struct zui_node node = {.kind = kind,
                            .direction = ZUI_COLUMN,
                            .align = ZUI_ALIGN_START,
                            .justify = ZUI_JUSTIFY_START,
                            .parent = parent,
                            .max_value = 1.f,
                            .step = 1.f,
                            .text = "",
                            .text_size = ZUI_DEFAULT_TEXT_SIZE,
                            .visible = true,
                            .enabled = true,
                            .focusable = kind == ZUI_BUTTON || kind == ZUI_SLIDER || kind == ZUI_CHECKBOX};
    if (kind == ZUI_SLIDER) node.max_value = 100.f;
    tree->nodes[tree->count] = node;
    return (int32_t)tree->count++;
}

static bool node_id_ok(const struct zui_tree* tree, int32_t id) {
    return tree && tree->count <= ZUI_MAX_NODES && id >= 0 && (size_t)id < tree->count;
}

bool zui_set_text(struct zui_tree* tree, int32_t node, const char* text) {
    if (!node_id_ok(tree, node) || !text) return false;
    tree->nodes[node].text = text;
    return true;
}

static float clamp_dimension(float value, float minimum, float maximum) {
    if (value < minimum) value = minimum;
    if (maximum > 0.f && value > maximum) value = maximum;
    if (value > (float)ZUI_MAX_EXTENT) value = (float)ZUI_MAX_EXTENT;
    return value;
}

static float axis_min(const struct zui_node* node, bool row) { return row ? node->min_w : node->min_h; }

static float axis_max(const struct zui_node* node, bool row) { return row ? node->max_w : node->max_h; }

static float axis_clamp(const struct zui_node* node, bool row, float value) {
    return clamp_dimension(value, axis_min(node, row), axis_max(node, row));
}

static struct zui_size text_metrics(const struct zui_node* node) {
    size_t length = strlen(node->text);
    size_t advance = ((size_t)node->text_size + 1) / 2;
    struct zui_size size = {0.f, (float)node->text_size + 4.f};
    if (length > (size_t)ZUI_MAX_EXTENT / advance)
        size.w = (float)ZUI_MAX_EXTENT;
    else
        size.w = (float)(length * advance);
    return size;
}

static struct zui_size leaf_intrinsic(const struct zui_node* node) {
    struct zui_size text = text_metrics(node);
    struct zui_size size = text;
    float font = (float)node->text_size;
    switch (node->kind) {
    case ZUI_BUTTON:
        size.w += font * 2.f;
        size.h = size.h + font * .5f > 36.f ? size.h + font * .5f : 36.f;
        break;
    case ZUI_SLIDER:
        size.w = 160.f;
        size.h = node->text[0] ? text.h + 24.f : 24.f;
        break;
    case ZUI_CHECKBOX:
        size.w += 32.f;
        size.h = text.h > 24.f ? text.h : 24.f;
        break;
    case ZUI_PROGRESS:
        size.w = 160.f;
        size.h = 20.f;
        break;
    default: break;
    }
    return size;
}

static struct zui_size children_intrinsic(struct zui_tree* tree, size_t parent) {
    const struct zui_node* node = &tree->nodes[parent];
    bool row = node->direction == ZUI_ROW;
    struct zui_size size = {0};
    size_t children = 0;
    for (size_t i = 0; i < tree->count; ++i) {
        const struct zui_node* child = &tree->nodes[i];
        if (child->parent != (int32_t)parent || !child->visible) continue;
        float main = row ? child->measured.w : child->measured.h;
        float cross = row ? child->measured.h : child->measured.w;
        if (child->flex_basis > 0.f) main = axis_clamp(child, row, child->flex_basis);
        float* main_total = row ? &size.w : &size.h;
        float* cross_total = row ? &size.h : &size.w;
        *main_total += main + (children ? node->gap : 0.f);
        if (cross > *cross_total) *cross_total = cross;
        ++children;
    }
    return size;
}

static bool measure_node(struct zui_tree* tree, size_t index, size_t depth) {
    if (depth > ZUI_MAX_DEPTH) return false;
    struct zui_node* node = &tree->nodes[index];
    if (!node->visible) return true;
    for (size_t i = 0; i < tree->count; ++i)
        if (tree->nodes[i].parent == (int32_t)index && !measure_node(tree, i, depth + 1)) return false;
    struct zui_size intrinsic = container_kind(node->kind) ? children_intrinsic(tree, index) : leaf_intrinsic(node);
    if (container_kind(node->kind)) {
        node->content = intrinsic;
        intrinsic.w += node->padding[ZUI_LEFT] + node->padding[ZUI_RIGHT];
        intrinsic.h += node->padding[ZUI_TOP] + node->padding[ZUI_BOTTOM];
    }
    if (node->preferred_w > 0.f) intrinsic.w = node->preferred_w;
    if (node->preferred_h > 0.f) intrinsic.h = node->preferred_h;
    node->measured.w = clamp_dimension(intrinsic.w, node->min_w, node->max_w);
    node->measured.h = clamp_dimension(intrinsic.h, node->min_h, node->max_h);
    return isfinite(node->measured.w) && isfinite(node->measured.h);
}

static struct zui_rect content_rect(const struct zui_node* node) {
    struct zui_rect rect = {node->rect.x + node->padding[ZUI_LEFT], node->rect.y + node->padding[ZUI_TOP],
                            node->rect.w - node->padding[ZUI_LEFT] - node->padding[ZUI_RIGHT],
                            node->rect.h - node->padding[ZUI_TOP] - node->padding[ZUI_BOTTOM]};
    if (rect.w < 0.f) rect.w = 0.f;
    if (rect.h < 0.f) rect.h = 0.f;
    return rect;
}

static float capped_scroll(float limit) {
    if (limit < 0.f) limit = 0.f;
    if (limit > (float)ZUI_MAX_EXTENT) limit = (float)ZUI_MAX_EXTENT;
    return limit;
}

static void clamp_scroll(struct zui_node* node) {
    struct zui_rect inner = content_rect(node);
    float max_x = capped_scroll(node->content.w - inner.w);
    float max_y = capped_scroll(node->content.h - inner.h);
    if (node->scroll_x > max_x) node->scroll_x = max_x;
    if (node->scroll_y > max_y) node->scroll_y = max_y;
}

struct zui_lines {
    size_t count;
    uint32_t of[ZUI_MAX_NODES];
    unsigned items[ZUI_MAX_NODES];
    float main[ZUI_MAX_NODES];
    float cross[ZUI_MAX_NODES];
    float base_main[ZUI_MAX_NODES];
    float base_cross[ZUI_MAX_NODES];
};

static void add_line_child(const struct zui_node* parent, size_t child, size_t line, struct zui_lines* lines) {
    float gap = lines->items[line] ? parent->gap : 0.f;
    lines->of[child] = (uint32_t)line;
    lines->main[line] += lines->base_main[child] + gap;
    if (lines->base_cross[child] > lines->cross[line]) lines->cross[line] = lines->base_cross[child];
    ++lines->items[line];
}

static void build_lines(const struct zui_tree* tree, size_t parent, float inner_main, struct zui_lines* lines) {
    const struct zui_node* node = &tree->nodes[parent];
    bool row = node->direction == ZUI_ROW;
    memset(lines, 0, sizeof(*lines));
    lines->count = 1;
    for (size_t i = 0; i < tree->count; ++i) {
        const struct zui_node* child = &tree->nodes[i];
        if (child->parent != (int32_t)parent || !child->visible) continue;
        float main = row ? child->measured.w : child->measured.h;
        if (child->flex_basis > 0.f) main = child->flex_basis;
        size_t line = lines->count - 1;
        float gap = lines->items[line] ? node->gap : 0.f;
        lines->base_main[i] = axis_clamp(child, row, main);
        lines->base_cross[i] = row ? child->measured.h : child->measured.w;
        if (node->wrap && lines->items[line] && lines->main[line] + gap + lines->base_main[i] > inner_main) {
            ++lines->count;
            ++line;
        }
        add_line_child(node, i, line, lines);
    }
}

static double line_grow(const struct zui_tree* tree, size_t parent, const bool active[ZUI_MAX_NODES]) {
    double weight = 0.0;
    for (size_t i = 0; i < tree->count; ++i) {
        const struct zui_node* child = &tree->nodes[i];
        if (active[i] && child->parent == (int32_t)parent && child->flex_grow > 0.f) weight += (double)child->flex_grow;
    }
    return weight;
}

static int32_t first_limited(const struct zui_tree* tree, size_t parent, size_t line, const bool active[ZUI_MAX_NODES],
                             double remaining, double weight, const struct zui_lines* lines) {
    bool row = tree->nodes[parent].direction == ZUI_ROW;
    for (size_t i = 0; i < tree->count; ++i) {
        const struct zui_node* child = &tree->nodes[i];
        if (!active[i] || child->parent != (int32_t)parent || lines->of[i] != line) continue;
        double extra = weight > 0.0 ? remaining * (double)child->flex_grow / weight : 0.0;
        float raw = lines->base_main[i] + (float)extra;
        if (axis_clamp(child, row, raw) != raw) return (int32_t)i;
    }
    return ZUI_NONE;
}

static void distribute_grow(const struct zui_tree* tree, size_t parent, size_t line, const bool active[ZUI_MAX_NODES],
                            double remaining, double weight, struct zui_lines* lines) {
    unsigned left = 0;
    double used = 0.0;
    for (size_t i = 0; i < tree->count; ++i)
        if (active[i] && tree->nodes[i].parent == (int32_t)parent && lines->of[i] == line) ++left;
    for (size_t i = 0; i < tree->count; ++i) {
        const struct zui_node* child = &tree->nodes[i];
        if (!active[i] || child->parent != (int32_t)parent || lines->of[i] != line) continue;
        --left;
        double extra = left ? remaining * (double)child->flex_grow / weight : remaining - used;
        lines->base_main[i] += (float)extra;
        used += extra;
    }
}

static void recompute_line(const struct zui_tree* tree, size_t parent, size_t line, struct zui_lines* lines) {
    const struct zui_node* node = &tree->nodes[parent];
    unsigned seen = 0;
    lines->main[line] = 0.f;
    lines->cross[line] = 0.f;
    for (size_t i = 0; i < tree->count; ++i) {
        const struct zui_node* child = &tree->nodes[i];
        if (child->parent != (int32_t)parent || !child->visible || lines->of[i] != line) continue;
        lines->main[line] += lines->base_main[i] + (seen ? node->gap : 0.f);
        ++seen;
        if (lines->base_cross[i] > lines->cross[line]) lines->cross[line] = lines->base_cross[i];
    }
}

static void resolve_line(const struct zui_tree* tree, size_t parent, size_t line, float inner_main,
                         struct zui_lines* lines) {
    bool active[ZUI_MAX_NODES] = {false};
    unsigned active_count = 0;
    for (size_t i = 0; i < tree->count; ++i) {
        if (tree->nodes[i].parent == (int32_t)parent && lines->of[i] == line && tree->nodes[i].visible &&
            tree->nodes[i].flex_grow > 0.f) {
            active[i] = true;
            ++active_count;
        }
    }
    double remaining = (double)inner_main - (double)lines->main[line];
    if (remaining < 0.0) remaining = 0.0;
    for (unsigned pass = 0; pass < active_count; ++pass) {
        double weight = line_grow(tree, parent, active);
        if (!(weight > 0.0)) break;
        int32_t limited = first_limited(tree, parent, line, active, remaining, weight, lines);
        if (limited == ZUI_NONE) {
            distribute_grow(tree, parent, line, active, remaining, weight, lines);
            break;
        }
        const struct zui_node* child = &tree->nodes[limited];
        bool row = tree->nodes[parent].direction == ZUI_ROW;
        float base = lines->base_main[limited];
        float raw = base + (float)(remaining * (double)child->flex_grow / weight);
        float bounded = axis_clamp(child, row, raw);
        lines->base_main[limited] = bounded;
        active[limited] = false;
        remaining -= (double)bounded - (double)base;
        if (remaining < 0.0) remaining = 0.0;
    }
    recompute_line(tree, parent, line, lines);
}

static void justify_metrics(enum zui_justify justify, float available, float used, unsigned items, float gap,
                            float* start, float* extra) {
    float left = available - used;
    if (left < 0.f) left = 0.f;
    *start = 0.f;
    *extra = 0.f;
    switch (justify) {
    case ZUI_JUSTIFY_CENTER: *start = left * .5f; break;
    case ZUI_JUSTIFY_END: *start = left; break;
    case ZUI_JUSTIFY_SPACE_BETWEEN:
        if (items > 1) *extra = left / (float)(items - 1);
        break;
    case ZUI_JUSTIFY_SPACE_AROUND:
        if (items) {
            *extra = left / (float)items;
            *start = *extra * .5f;
        }
        break;
    case ZUI_JUSTIFY_SPACE_EVENLY:
        *extra = left / (float)(items + 1);
        *start = *extra;
        break;
    default: break;
    }
    *extra += gap;
}

static float align_offset(enum zui_align align, float line_cross, float child_cross) {
    if (align == ZUI_ALIGN_CENTER) return (line_cross - child_cross) * .5f;
    if (align == ZUI_ALIGN_END) return line_cross - child_cross;
    return 0.f;
}

static bool automatic_cross(const struct zui_node* node, bool row) {
    return row ? node->preferred_h == 0.f : node->preferred_w == 0.f;
}

static bool place_node(struct zui_tree* tree, size_t index, struct zui_rect rect, size_t depth);

static bool place_line(struct zui_tree* tree, size_t parent, size_t line, struct zui_rect inner, float cross_at,
                       float line_cross, struct zui_lines* lines, size_t depth) {
    const struct zui_node* node = &tree->nodes[parent];
    bool row = node->direction == ZUI_ROW;
    float available = row ? inner.w : inner.h;
    float start, gap;
    justify_metrics(node->justify, available, lines->main[line], lines->items[line], node->gap, &start, &gap);
    float main_at = start;
    for (size_t i = 0; i < tree->count; ++i) {
        struct zui_node* child = &tree->nodes[i];
        if (child->parent != (int32_t)parent || !child->visible || lines->of[i] != line) continue;
        float cross = lines->base_cross[i];
        if (node->align == ZUI_ALIGN_STRETCH && automatic_cross(child, row))
            cross = axis_clamp(child, !row, line_cross);
        float cross_pos = cross_at + align_offset(node->align, line_cross, cross);
        struct zui_rect rect;
        if (row) {
            rect = (struct zui_rect){inner.x + main_at, inner.y + cross_pos, lines->base_main[i], cross};
        } else {
            rect = (struct zui_rect){inner.x + cross_pos, inner.y + main_at, cross, lines->base_main[i]};
        }
        if (!place_node(tree, i, rect, depth + 1)) return false;
        main_at += lines->base_main[i] + gap;
    }
    return true;
}

static float total_cross(const struct zui_node* node, const struct zui_lines* lines) {
    float total = 0.f;
    for (size_t i = 0; i < lines->count; ++i) total += lines->cross[i] + (i ? node->gap : 0.f);
    return total;
}

static float maximum_main(const struct zui_lines* lines) {
    float maximum = 0.f;
    for (size_t i = 0; i < lines->count; ++i)
        if (lines->main[i] > maximum) maximum = lines->main[i];
    return maximum;
}

static bool valid_rect(struct zui_rect rect) {
    return isfinite(rect.x) && isfinite(rect.y) && isfinite(rect.w) && isfinite(rect.h) && rect.w >= 0.f &&
           rect.h >= 0.f;
}

static bool place_children(struct zui_tree* tree, size_t parent, size_t depth) {
    struct zui_node* node = &tree->nodes[parent];
    bool row = node->direction == ZUI_ROW;
    struct zui_rect inner = content_rect(node);
    struct zui_lines lines;
    build_lines(tree, parent, row ? inner.w : inner.h, &lines);
    for (size_t i = 0; i < lines.count; ++i) resolve_line(tree, parent, i, row ? inner.w : inner.h, &lines);
    if (lines.count == 1) {
        float avail = row ? inner.h : inner.w;
        if (avail > lines.cross[0]) lines.cross[0] = avail;
    }
    float main = maximum_main(&lines);
    float cross = total_cross(node, &lines);
    node->content = row ? (struct zui_size){main, cross} : (struct zui_size){cross, main};
    clamp_scroll(node);
    inner.x -= node->scroll_x;
    inner.y -= node->scroll_y;
    float cross_at = 0.f;
    for (size_t i = 0; i < lines.count; ++i) {
        if (i) cross_at += node->gap;
        if (!place_line(tree, parent, i, inner, cross_at, lines.cross[i], &lines, depth)) return false;
        cross_at += lines.cross[i];
    }
    return true;
}

static bool place_node(struct zui_tree* tree, size_t index, struct zui_rect rect, size_t depth) {
    if (depth > ZUI_MAX_DEPTH || !valid_rect(rect)) return false;
    struct zui_node* node = &tree->nodes[index];
    if (!node->visible) return true;
    node->rect = rect;
    return !container_kind(node->kind) || place_children(tree, index, depth);
}

static void clear_layout(struct zui_tree* tree) {
    for (size_t i = 0; i < tree->count; ++i) {
        tree->nodes[i].rect = (struct zui_rect){0};
        tree->nodes[i].measured = (struct zui_size){0};
        tree->nodes[i].content = (struct zui_size){0};
    }
}

bool zui_layout(struct zui_tree* tree, float viewport_w, float viewport_h) {
    if (!validate_tree(tree) || !valid_extent(viewport_w) || !valid_extent(viewport_h)) return false;
    clear_layout(tree);
    if (!measure_node(tree, 0, 1)) return false;
    const struct zui_node* root = &tree->nodes[0];
    struct zui_rect rect = {0.f, 0.f, clamp_dimension(viewport_w, root->min_w, root->max_w),
                            clamp_dimension(viewport_h, root->min_h, root->max_h)};
    if (place_node(tree, 0, rect, 1)) return true;
    clear_layout(tree);
    return false;
}

static bool node_usable(const struct zui_tree* tree, int32_t index) {
    if (!tree || index < 0 || (size_t)index >= tree->count) return false;
    for (size_t depth = 0; depth < ZUI_MAX_DEPTH; ++depth) {
        const struct zui_node* node = &tree->nodes[index];
        if (!node->visible || !node->enabled) return false;
        if (node->parent == ZUI_NONE) return true;
        index = node->parent;
        if (index < 0 || (size_t)index >= tree->count) return false;
    }
    return false;
}

static bool focusable_node(const struct zui_tree* tree, size_t index) {
    return tree->nodes[index].focusable && node_usable(tree, (int32_t)index);
}

static bool focus_before(const struct zui_tree* tree, int32_t a, int32_t b) {
    if (a == b) return false;
    if (b == ZUI_NONE) return true;
    unsigned a_order = tree->nodes[a].tab_order;
    unsigned b_order = tree->nodes[b].tab_order;
    if ((a_order > 0) != (b_order > 0)) return a_order > 0;
    if (a_order && a_order != b_order) return a_order < b_order;
    return a < b;
}

static bool focus_prefers(const struct zui_tree* tree, int32_t candidate, int32_t incumbent, bool reverse) {
    if (incumbent == ZUI_NONE) return true;
    return reverse ? focus_before(tree, incumbent, candidate) : focus_before(tree, candidate, incumbent);
}

static void focus_consider(const struct zui_tree* tree, size_t index, int32_t current, bool current_valid, bool reverse,
                           int32_t* first, int32_t* adjacent) {
    if (!focusable_node(tree, index)) return;
    int32_t id = (int32_t)index;
    if (focus_prefers(tree, id, *first, reverse)) *first = id;
    if (!current_valid) return;
    bool after = reverse ? focus_before(tree, id, current) : focus_before(tree, current, id);
    if (after && focus_prefers(tree, id, *adjacent, reverse)) *adjacent = id;
}

static int32_t focus_step(const struct zui_tree* tree, int32_t current, bool reverse) {
    if (!tree || tree->count > ZUI_MAX_NODES) return ZUI_NONE;
    int32_t first = ZUI_NONE;
    int32_t adjacent = ZUI_NONE;
    bool current_valid = current >= 0 && (size_t)current < tree->count;
    for (size_t i = 0; i < tree->count; ++i)
        focus_consider(tree, i, current, current_valid, reverse, &first, &adjacent);
    return adjacent == ZUI_NONE ? first : adjacent;
}

int32_t zui_focus_next(const struct zui_tree* tree, int32_t current) { return focus_step(tree, current, false); }

int32_t zui_focus_prev(const struct zui_tree* tree, int32_t current) { return focus_step(tree, current, true); }

static bool point_in_rect(float x, float y, struct zui_rect rect) {
    return rect.w > 0.f && rect.h > 0.f && x >= rect.x && y >= rect.y && x < rect.x + rect.w && y < rect.y + rect.h;
}

static int32_t hit_node(const struct zui_tree* tree, size_t index, float x, float y, size_t depth) {
    if (depth > ZUI_MAX_DEPTH || !tree->nodes[index].visible) return ZUI_NONE;
    const struct zui_node* node = &tree->nodes[index];
    bool descend = node->kind != ZUI_SCROLL_VIEW || point_in_rect(x, y, content_rect(node));
    if (descend) {
        for (size_t i = tree->count; i-- > 0;) {
            if (tree->nodes[i].parent != (int32_t)index) continue;
            int32_t hit = hit_node(tree, i, x, y, depth + 1);
            if (hit != ZUI_NONE) return hit;
        }
    }
    return point_in_rect(x, y, node->rect) ? (int32_t)index : ZUI_NONE;
}

int32_t zui_hit_test(const struct zui_tree* tree, float x, float y) {
    if (!validate_tree(tree) || !isfinite(x) || !isfinite(y)) return ZUI_NONE;
    return hit_node(tree, 0, x, y, 1);
}

static struct zui_event event_none(void) { return (struct zui_event){.node = ZUI_NONE}; }

static struct zui_event event_make(enum zui_event_kind kind, int32_t node, float value) {
    return (struct zui_event){kind, node, value};
}

void zui_interaction_init(struct zui_interaction* state) {
    if (state) *state = (struct zui_interaction){ZUI_NONE, ZUI_NONE, ZUI_NONE, false};
}

static struct zui_event activate_node(struct zui_tree* tree, int32_t index) {
    if (!node_usable(tree, index)) return event_none();
    struct zui_node* node = &tree->nodes[index];
    if (node->kind == ZUI_BUTTON) return event_make(ZUI_EVENT_ACTIVATE, index, 0.f);
    if (node->kind == ZUI_CHECKBOX) {
        node->value = node->value >= .5f ? 0.f : 1.f;
        return event_make(ZUI_EVENT_VALUE_CHANGED, index, node->value);
    }
    return event_none();
}

static struct zui_event set_slider_value(struct zui_tree* tree, int32_t index, float value) {
    struct zui_node* node = &tree->nodes[index];
    if (value < node->min_value) value = node->min_value;
    if (value > node->max_value) value = node->max_value;
    if (value == node->value) return event_none();
    node->value = value;
    return event_make(ZUI_EVENT_VALUE_CHANGED, index, value);
}

static struct zui_event slider_from_x(struct zui_tree* tree, int32_t index, float x) {
    const struct zui_node* node = &tree->nodes[index];
    if (node->rect.w <= 0.f) return event_none();
    float fraction = (x - node->rect.x) / node->rect.w;
    if (fraction < 0.f) fraction = 0.f;
    if (fraction > 1.f) fraction = 1.f;
    float value = node->min_value + fraction * (node->max_value - node->min_value);
    return set_slider_value(tree, index, value);
}

struct zui_event zui_pointer_move(struct zui_tree* tree, struct zui_interaction* state, float x, float y) {
    if (!validate_tree(tree) || !state || !isfinite(x) || !isfinite(y)) return event_none();
    state->hover = zui_hit_test(tree, x, y);
    if (state->pointer_down && state->active != ZUI_NONE && node_usable(tree, state->active) &&
        tree->nodes[state->active].kind == ZUI_SLIDER)
        return slider_from_x(tree, state->active, x);
    return event_none();
}

static bool pointer_widget(enum zui_widget kind) {
    return kind == ZUI_BUTTON || kind == ZUI_SLIDER || kind == ZUI_CHECKBOX;
}

static struct zui_event pointer_release(struct zui_tree* tree, struct zui_interaction* state, int32_t hit) {
    int32_t active = state->active;
    state->pointer_down = false;
    state->active = ZUI_NONE;
    if (hit == active && active != ZUI_NONE) return activate_node(tree, active);
    return event_none();
}

static struct zui_event pointer_press(struct zui_tree* tree, struct zui_interaction* state, int32_t hit, float x) {
    state->pointer_down = true;
    state->active = ZUI_NONE;
    struct zui_event event = event_none();
    if (hit != ZUI_NONE && node_usable(tree, hit)) {
        if (tree->nodes[hit].focusable && state->focus != hit) {
            state->focus = hit;
            event = event_make(ZUI_EVENT_FOCUS_CHANGED, hit, 0.f);
        }
        if (pointer_widget(tree->nodes[hit].kind)) state->active = hit;
    }
    if (state->active != ZUI_NONE && tree->nodes[state->active].kind == ZUI_SLIDER) {
        struct zui_event changed = slider_from_x(tree, state->active, x);
        if (changed.kind != ZUI_EVENT_NONE) event = changed;
    }
    return event;
}

struct zui_event zui_pointer_button(struct zui_tree* tree, struct zui_interaction* state, float x, float y, bool down) {
    if (!validate_tree(tree) || !state || !isfinite(x) || !isfinite(y)) return event_none();
    int32_t hit = zui_hit_test(tree, x, y);
    state->hover = hit;
    if (!down) return pointer_release(tree, state, hit);
    return pointer_press(tree, state, hit, x);
}

static struct zui_event key_slider(struct zui_tree* tree, int32_t index, enum zui_key key) {
    const struct zui_node* node = &tree->nodes[index];
    float value = node->value;
    float step = node->step > 0.f ? node->step : 1.f;
    switch (key) {
    case ZUI_KEY_LEFT:
    case ZUI_KEY_DOWN: value -= step; break;
    case ZUI_KEY_RIGHT:
    case ZUI_KEY_UP: value += step; break;
    case ZUI_KEY_HOME: value = node->min_value; break;
    case ZUI_KEY_END: value = node->max_value; break;
    default: return event_none();
    }
    return set_slider_value(tree, index, value);
}

static float scroll_limit(const struct zui_node* node, bool horizontal) {
    struct zui_rect inner = content_rect(node);
    float limit = horizontal ? node->content.w - inner.w : node->content.h - inner.h;
    return capped_scroll(limit);
}

bool zui_scroll_by(struct zui_tree* tree, int32_t node, float dx, float dy) {
    if (!validate_tree(tree) || node < 0 || (size_t)node >= tree->count || tree->nodes[node].kind != ZUI_SCROLL_VIEW ||
        !node_usable(tree, node) || !isfinite(dx) || !isfinite(dy) || fabsf(dx) > (float)ZUI_MAX_EXTENT ||
        fabsf(dy) > (float)ZUI_MAX_EXTENT)
        return false;
    struct zui_node* view = &tree->nodes[node];
    float old_x = view->scroll_x;
    float old_y = view->scroll_y;
    view->scroll_x += dx;
    view->scroll_y += dy;
    if (view->scroll_x < 0.f) view->scroll_x = 0.f;
    if (view->scroll_y < 0.f) view->scroll_y = 0.f;
    float max_x = scroll_limit(view, true);
    float max_y = scroll_limit(view, false);
    if (view->scroll_x > max_x) view->scroll_x = max_x;
    if (view->scroll_y > max_y) view->scroll_y = max_y;
    return old_x != view->scroll_x || old_y != view->scroll_y;
}

static struct zui_event key_scroll(struct zui_tree* tree, int32_t index, enum zui_key key) {
    float dx = key == ZUI_KEY_LEFT ? -40.f : key == ZUI_KEY_RIGHT ? 40.f : 0.f;
    float dy = key == ZUI_KEY_UP ? -40.f : key == ZUI_KEY_DOWN ? 40.f : 0.f;
    if (!dx && !dy) return event_none();
    if (!zui_scroll_by(tree, index, dx, dy)) return event_none();
    return event_make(ZUI_EVENT_SCROLL, index, 0.f);
}

static struct zui_event key_focus(struct zui_tree* tree, struct zui_interaction* state, enum zui_key key) {
    int32_t next = key == ZUI_KEY_NEXT ? zui_focus_next(tree, state->focus) : zui_focus_prev(tree, state->focus);
    if (next == ZUI_NONE || next == state->focus) return event_none();
    state->focus = next;
    return event_make(ZUI_EVENT_FOCUS_CHANGED, next, 0.f);
}

struct zui_event zui_key(struct zui_tree* tree, struct zui_interaction* state, enum zui_key key) {
    if (!validate_tree(tree) || !state) return event_none();
    if (key == ZUI_KEY_NEXT || key == ZUI_KEY_PREV) return key_focus(tree, state, key);
    if (state->focus < 0 || (size_t)state->focus >= tree->count || !node_usable(tree, state->focus))
        return event_none();
    enum zui_widget kind = tree->nodes[state->focus].kind;
    if (kind == ZUI_SLIDER) return key_slider(tree, state->focus, key);
    if (kind == ZUI_SCROLL_VIEW) return key_scroll(tree, state->focus, key);
    if (key == ZUI_KEY_ACTIVATE || key == ZUI_KEY_SPACE) return activate_node(tree, state->focus);
    return event_none();
}

struct zui_theme zui_theme_preset(enum zui_theme_kind kind) {
    if (kind == ZUI_THEME_LIGHT)
        return (struct zui_theme){{244, 246, 250, 255},
                                  {255, 255, 255, 255},
                                  {25, 32, 44, 255},
                                  {74, 85, 104, 255},
                                  {38, 99, 235, 255},
                                  {255, 255, 255, 255},
                                  {151, 161, 177, 255},
                                  {18, 116, 202, 255},
                                  {104, 112, 125, 255},
                                  {211, 216, 226, 255},
                                  1.f,
                                  2.f};
    if (kind == ZUI_THEME_HIGH_CONTRAST)
        return (struct zui_theme){{0, 0, 0, 255},
                                  {0, 0, 0, 255},
                                  {255, 255, 255, 255},
                                  {255, 255, 255, 255},
                                  {255, 255, 0, 255},
                                  {0, 0, 0, 255},
                                  {255, 255, 255, 255},
                                  {255, 255, 0, 255},
                                  {180, 180, 180, 255},
                                  {255, 255, 255, 255},
                                  2.f,
                                  3.f};
    return (struct zui_theme){{17, 24, 39, 255},
                              {31, 41, 55, 255},
                              {243, 244, 246, 255},
                              {156, 163, 175, 255},
                              {59, 130, 246, 255},
                              {255, 255, 255, 255},
                              {75, 85, 99, 255},
                              {96, 165, 250, 255},
                              {156, 163, 175, 255},
                              {55, 65, 81, 255},
                              1.f,
                              2.f};
}

struct draw_context {
    const struct zui_tree* tree;
    const struct zui_interaction* state;
    const struct zui_theme* theme;
    struct zui_draw_list* list;
};

static void emit_command(struct zui_draw_list* list, struct zui_draw_command command) {
    if (list->overflow) return;
    if (list->count == list->capacity) {
        list->overflow = true;
        return;
    }
    list->commands[list->count++] = command;
}

static void draw_rect(struct draw_context* context, struct zui_rect rect, struct zui_color color) {
    struct zui_draw_command command = {.kind = ZUI_DRAW_RECT, .rect = rect, .color = color};
    emit_command(context->list, command);
}

static void draw_border(struct draw_context* context, struct zui_rect rect, struct zui_color color, float thickness) {
    struct zui_draw_command command = {.kind = ZUI_DRAW_BORDER, .rect = rect, .color = color, .thickness = thickness};
    emit_command(context->list, command);
}

static void draw_text(struct draw_context* context, struct zui_rect rect, const struct zui_node* node,
                      struct zui_color color) {
    struct zui_draw_command command = {.kind = ZUI_DRAW_TEXT_SPAN,
                                       .rect = rect,
                                       .color = color,
                                       .text_size = (float)node->text_size,
                                       .text = node->text,
                                       .text_length = strlen(node->text)};
    emit_command(context->list, command);
}

static void draw_clip(struct draw_context* context, enum zui_draw_kind kind, struct zui_rect rect) {
    struct zui_draw_command command = {.kind = kind, .rect = rect};
    emit_command(context->list, command);
}

static void draw_centered_text(struct draw_context* context, const struct zui_node* node, struct zui_color color) {
    struct zui_size text = text_metrics(node);
    struct zui_rect rect = {node->rect.x + (node->rect.w - text.w) * .5f, node->rect.y + (node->rect.h - text.h) * .5f,
                            text.w, text.h};
    draw_text(context, rect, node, color);
}

static void draw_label_node(struct draw_context* context, const struct zui_node* node, bool enabled) {
    struct zui_size text = text_metrics(node);
    struct zui_rect rect = {node->rect.x, node->rect.y, text.w, text.h};
    draw_text(context, rect, node, enabled ? context->theme->text : context->theme->disabled);
}

static void draw_button_node(struct draw_context* context, const struct zui_node* node, int32_t index, bool enabled) {
    const struct zui_interaction* state = context->state;
    bool active = state && state->active == index && state->pointer_down;
    bool hover = state && state->hover == index;
    struct zui_color fill = context->theme->panel;
    struct zui_color text = enabled ? context->theme->text : context->theme->disabled;
    if (enabled && hover) fill = context->theme->track;
    if (enabled && active) {
        fill = context->theme->accent;
        text = context->theme->accent_text;
    }
    draw_rect(context, node->rect, fill);
    draw_border(context, node->rect, context->theme->border, context->theme->border_width);
    draw_centered_text(context, node, text);
}

static void draw_checkbox_node(struct draw_context* context, const struct zui_node* node, bool enabled) {
    float box = node->rect.h < 24.f ? node->rect.h : 24.f;
    struct zui_rect rect = {node->rect.x, node->rect.y + (node->rect.h - box) * .5f, box, box};
    struct zui_color color = enabled ? context->theme->text : context->theme->disabled;
    draw_border(context, rect, color, context->theme->border_width);
    if (node->value >= .5f) {
        float inset = box >= 8.f ? 4.f : box * .25f;
        struct zui_rect mark = {rect.x + inset, rect.y + inset, box - inset * 2.f, box - inset * 2.f};
        draw_rect(context, mark, context->theme->accent);
    }
    struct zui_size text = text_metrics(node);
    struct zui_rect label = {node->rect.x + 32.f, node->rect.y + (node->rect.h - text.h) * .5f, text.w, text.h};
    draw_text(context, label, node, color);
}

static float value_fraction(const struct zui_node* node) {
    float range = node->max_value - node->min_value;
    if (range <= 0.f) return 0.f;
    float fraction = (node->value - node->min_value) / range;
    if (fraction < 0.f) return 0.f;
    return fraction > 1.f ? 1.f : fraction;
}

static void draw_slider_node(struct draw_context* context, const struct zui_node* node, bool enabled) {
    struct zui_size text = text_metrics(node);
    float label_h = node->text[0] ? text.h : 0.f;
    if (label_h > node->rect.h) label_h = node->rect.h;
    if (label_h) {
        struct zui_rect label = {node->rect.x, node->rect.y, text.w, text.h};
        draw_text(context, label, node, enabled ? context->theme->text : context->theme->disabled);
    }
    float track_y = node->rect.y + label_h + (node->rect.h - label_h - 4.f) * .5f;
    struct zui_rect track = {node->rect.x, track_y, node->rect.w, 4.f};
    struct zui_color color = enabled ? context->theme->accent : context->theme->disabled;
    float fraction = value_fraction(node);
    draw_rect(context, track, context->theme->track);
    struct zui_rect fill = track;
    fill.w *= fraction;
    draw_rect(context, fill, color);
    float thumb_w = node->rect.w < 12.f ? node->rect.w : 12.f;
    struct zui_rect thumb = {node->rect.x + (node->rect.w - thumb_w) * fraction, node->rect.y + label_h, thumb_w,
                             node->rect.h - label_h};
    draw_rect(context, thumb, color);
}

static void draw_progress_node(struct draw_context* context, const struct zui_node* node) {
    draw_rect(context, node->rect, context->theme->track);
    struct zui_rect fill = node->rect;
    fill.w *= value_fraction(node);
    draw_rect(context, fill, context->theme->accent);
    draw_border(context, node->rect, context->theme->border, context->theme->border_width);
}

static void draw_visual(struct draw_context* context, size_t index, bool enabled) {
    const struct zui_node* node = &context->tree->nodes[index];
    switch (node->kind) {
    case ZUI_LABEL: draw_label_node(context, node, enabled); break;
    case ZUI_BUTTON: draw_button_node(context, node, (int32_t)index, enabled); break;
    case ZUI_CHECKBOX: draw_checkbox_node(context, node, enabled); break;
    case ZUI_SLIDER: draw_slider_node(context, node, enabled); break;
    case ZUI_PROGRESS: draw_progress_node(context, node); break;
    case ZUI_PANEL:
    case ZUI_SCROLL_VIEW:
        draw_rect(context, node->rect, context->theme->panel);
        draw_border(context, node->rect, context->theme->border, context->theme->border_width);
        break;
    default: break;
    }
}

static void draw_focus(struct draw_context* context, size_t index, bool enabled) {
    const struct zui_node* node = &context->tree->nodes[index];
    if (enabled && node->focusable && context->state && context->state->focus == (int32_t)index)
        draw_border(context, node->rect, context->theme->focus, context->theme->focus_width);
}

static void draw_node(struct draw_context* context, size_t index, bool enabled, size_t depth) {
    if (depth > ZUI_MAX_DEPTH) {
        context->list->overflow = true;
        return;
    }
    const struct zui_node* node = &context->tree->nodes[index];
    if (!node->visible) return;
    enabled = enabled && node->enabled;
    draw_visual(context, index, enabled);
    draw_focus(context, index, enabled);
    if (node->kind == ZUI_SCROLL_VIEW) draw_clip(context, ZUI_DRAW_CLIP_PUSH, content_rect(node));
    for (size_t i = 0; i < context->tree->count; ++i)
        if (context->tree->nodes[i].parent == (int32_t)index) draw_node(context, i, enabled, depth + 1);
    if (node->kind == ZUI_SCROLL_VIEW) draw_clip(context, ZUI_DRAW_CLIP_POP, (struct zui_rect){0});
}

bool zui_draw_list_init(struct zui_draw_list* list, struct zui_draw_command* storage, size_t capacity) {
    if (!list) return false;
    *list = (struct zui_draw_list){.commands = storage, .capacity = capacity};
    return storage && capacity > 0;
}

static bool valid_theme(const struct zui_theme* theme) {
    return theme && valid_extent(theme->border_width) && valid_extent(theme->focus_width);
}

bool zui_build_draw_list(const struct zui_tree* tree, const struct zui_interaction* state,
                         const struct zui_theme* theme, struct zui_draw_list* list) {
    if (!list) return false;
    list->count = 0;
    list->overflow = false;
    if (!list->commands || !list->capacity || !validate_tree(tree) || !valid_theme(theme)) return false;
    struct draw_context context = {tree, state, theme, list};
    draw_node(&context, 0, true, 1);
    if (list->overflow) {
        list->count = 0;
        return false;
    }
    return true;
}

static uint64_t hash_byte(uint64_t hash, uint8_t byte) { return (hash ^ byte) * UINT64_C(1099511628211); }

static uint64_t hash_u64(uint64_t hash, uint64_t value) {
    for (unsigned i = 0; i < 8; ++i) {
        hash = hash_byte(hash, (uint8_t)(value & 0xffu));
        value >>= 8;
    }
    return hash;
}

static int64_t quantized(float value) {
    double scaled = (double)value * ZUI_DIGEST_SCALE;
    if (scaled >= (double)INT64_MAX) return INT64_MAX;
    if (scaled <= (double)INT64_MIN) return INT64_MIN;
    return (int64_t)(scaled + (scaled >= 0.0 ? .5 : -.5));
}

static uint64_t hash_float(uint64_t hash, float value) { return hash_u64(hash, (uint64_t)quantized(value)); }

static bool digest_command_valid(const struct zui_draw_command* command) {
    if (command->kind < ZUI_DRAW_RECT || command->kind > ZUI_DRAW_CLIP_POP || !valid_rect(command->rect) ||
        !isfinite(command->thickness) || !isfinite(command->text_size))
        return false;
    return command->kind != ZUI_DRAW_TEXT_SPAN || command->text;
}

static uint64_t hash_color(uint64_t hash, struct zui_color color) {
    hash = hash_byte(hash, color.r);
    hash = hash_byte(hash, color.g);
    hash = hash_byte(hash, color.b);
    return hash_byte(hash, color.a);
}

static uint64_t hash_text(uint64_t hash, const struct zui_draw_command* command) {
    if (command->kind != ZUI_DRAW_TEXT_SPAN) return hash;
    hash = hash_u64(hash, command->text_length);
    for (size_t i = 0; i < command->text_length; ++i) hash = hash_byte(hash, (uint8_t)command->text[i]);
    return hash;
}

static uint64_t hash_command(uint64_t hash, const struct zui_draw_command* command) {
    hash = hash_u64(hash, (uint64_t)command->kind);
    hash = hash_float(hash, command->rect.x);
    hash = hash_float(hash, command->rect.y);
    hash = hash_float(hash, command->rect.w);
    hash = hash_float(hash, command->rect.h);
    hash = hash_color(hash, command->color);
    hash = hash_float(hash, command->thickness);
    hash = hash_float(hash, command->text_size);
    return hash_text(hash, command);
}

uint64_t zui_draw_list_digest(const struct zui_draw_list* list) {
    if (!list || list->count > list->capacity || (list->count && !list->commands)) return 0;
    uint64_t hash = UINT64_C(14695981039346656037);
    for (size_t i = 0; i < list->count; ++i) {
        if (!digest_command_valid(&list->commands[i])) return 0;
        hash = hash_command(hash, &list->commands[i]);
    }
    return hash ? hash : 1;
}
