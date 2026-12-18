/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: fixed-capacity scene hierarchy and transactional editing. */
#include "zscene/zscene.h"
#include <inttypes.h>
#include <math.h>
#include <stdio.h>
#include <string.h>
#define ZSCENE_NIL UINT32_MAX
#define ZSCENE_MAGIC UINT32_C(0x5a53434e)
struct zscene_trs {
    float pos[3];
    float rot[4];
    float scale[3];
};
struct zscene_node {
    uint32_t generation;
    uint32_t free_next;
    uint32_t parent;
    uint32_t first_child;
    uint32_t last_child;
    uint32_t prev_sibling;
    uint32_t next_sibling;
    uint32_t prop_head;
    struct zscene_trs local;
    struct zscene_trs world;
    char name[ZSCENE_NAME_MAX + 1];
    bool alive;
    bool dirty;
    bool world_valid;
    bool walk_changed;
    unsigned char visit;
};
struct zscene_prop {
    uint32_t owner;
    uint32_t next;
    uint32_t free_next;
    enum zscene_prop_type type;
    union zscene_prop_value value;
    char name[ZSCENE_PROP_NAME_MAX + 1];
    bool used;
};
struct zscene_prop_snapshot {
    union zscene_prop_value value;
    enum zscene_prop_type type;
    bool exists;
};
enum zscene_edit_kind {
    ZSCENE_EDIT_TRS,
    ZSCENE_EDIT_PARENT,
    ZSCENE_EDIT_PROP
};
struct zscene_edit {
    union {
        struct {
            struct zscene_trs before;
            struct zscene_trs after;
        } trs;
        struct {
            zscene_node_t before;
            zscene_node_t after;
        } parent;
        struct {
            struct zscene_prop_snapshot before;
            struct zscene_prop_snapshot after;
            char name[ZSCENE_PROP_NAME_MAX + 1];
        } prop;
    } data;
    zscene_node_t node;
    enum zscene_edit_kind kind;
    bool group_start;
    bool group_end;
};
struct zscene_layout {
    size_t nodes;
    size_t props;
    size_t edits;
    size_t total;
};
struct zscene_json {
    char *buf;
    size_t cap;
    size_t len;
    bool ok;
};
static const unsigned char *zscene_slot_c(const void *base, uint32_t i, size_t size)
{
    return (const unsigned char *)base + (size_t)i * size;
}
static unsigned char *zscene_slot(void *base, uint32_t i, size_t size)
{
    return (unsigned char *)base + (size_t)i * size;
}
static struct zscene_node zscene_read_node(const struct zscene *s, uint32_t i)
{
    struct zscene_node n;
    memcpy(&n, zscene_slot_c(s->nodes, i, sizeof n), sizeof n);
    return n;
}
static void zscene_write_node(struct zscene *s, uint32_t i, struct zscene_node n)
{
    memcpy(zscene_slot(s->nodes, i, sizeof n), &n, sizeof n);
}
static struct zscene_prop zscene_read_prop(const struct zscene *s, uint32_t i)
{
    struct zscene_prop p;
    memcpy(&p, zscene_slot_c(s->props, i, sizeof p), sizeof p);
    return p;
}
static void zscene_write_prop(struct zscene *s, uint32_t i, struct zscene_prop p)
{
    memcpy(zscene_slot(s->props, i, sizeof p), &p, sizeof p);
}
static struct zscene_edit zscene_read_edit(const struct zscene *s, uint32_t i)
{
    struct zscene_edit e;
    memcpy(&e, zscene_slot_c(s->edits, i, sizeof e), sizeof e);
    return e;
}
static void zscene_write_edit(struct zscene *s, uint32_t i, struct zscene_edit e)
{
    memcpy(zscene_slot(s->edits, i, sizeof e), &e, sizeof e);
}
static bool zscene_ok(const struct zscene *s)
{
    return s && s->magic == ZSCENE_MAGIC;
}
static uint32_t zscene_index(zscene_node_t node)
{
    return (uint32_t)node;
}
static uint32_t zscene_generation(zscene_node_t node)
{
    return (uint32_t)(node >> 32);
}
static zscene_node_t zscene_handle(const struct zscene *s, uint32_t i)
{
    if (i == ZSCENE_NIL)
        return ZSCENE_NODE_NULL;
    struct zscene_node n = zscene_read_node(s, i);
    return ((zscene_node_t)n.generation << 32) | i;
}
static bool zscene_lookup(const struct zscene *s, zscene_node_t node,
                          uint32_t *index, struct zscene_node *out)
{
    if (!zscene_ok(s) || node == ZSCENE_NODE_NULL)
        return false;
    uint32_t i = zscene_index(node);
    if (i >= s->max_nodes)
        return false;
    struct zscene_node n = zscene_read_node(s, i);
    if (!n.alive || n.generation != zscene_generation(node))
        return false;
    if (index)
        *index = i;
    if (out)
        *out = n;
    return true;
}
static bool zscene_layout_part(size_t *total, size_t count, size_t size,
                               size_t alignment, size_t *offset)
{
    if (*total > SIZE_MAX - (alignment - 1u))
        return false;
    size_t aligned = (*total + alignment - 1u) / alignment * alignment;
    if (count && size > (SIZE_MAX - aligned) / count)
        return false;
    *offset = aligned;
    *total = aligned + count * size;
    return true;
}
static bool zscene_layout_make(uint32_t max_nodes, uint32_t max_props,
                               uint32_t max_undo, struct zscene_layout *layout)
{
    if (!max_nodes)
        return false;
    size_t total = 0;
    if (!zscene_layout_part(&total, max_nodes, sizeof(struct zscene_node),
                            _Alignof(struct zscene_node), &layout->nodes))
        return false;
    if (!zscene_layout_part(&total, max_props, sizeof(struct zscene_prop),
                            _Alignof(struct zscene_prop), &layout->props))
        return false;
    if (!zscene_layout_part(&total, max_undo, sizeof(struct zscene_edit),
                            _Alignof(struct zscene_edit), &layout->edits))
        return false;
    size_t padding = _Alignof(max_align_t) - 1u;
    if (total > SIZE_MAX - padding)
        return false;
    layout->total = total + padding;
    return true;
}
size_t zscene_bytes_needed(uint32_t max_nodes, uint32_t max_props,
                           uint32_t max_undo)
{
    struct zscene_layout layout;
    if (!zscene_layout_make(max_nodes, max_props, max_undo, &layout))
        return 0;
    return layout.total;
}
static struct zscene_trs zscene_identity(void)
{
    struct zscene_trs trs = {{0.0f, 0.0f, 0.0f},
                             {0.0f, 0.0f, 0.0f, 1.0f},
                             {1.0f, 1.0f, 1.0f}};
    return trs;
}
bool zscene_init(struct zscene *s, void *mem, size_t mem_bytes,
                 uint32_t max_nodes, uint32_t max_props, uint32_t max_undo)
{
    if (!s)
        return false;
    memset(s, 0, sizeof(*s));
    struct zscene_layout layout;
    if (!mem || !zscene_layout_make(max_nodes, max_props, max_undo, &layout))
        return false;
    size_t alignment = _Alignof(max_align_t);
    size_t misalignment = (size_t)((uintptr_t)mem % alignment);
    size_t padding = misalignment ? alignment - misalignment : 0;
    size_t raw_bytes = layout.total - (alignment - 1u);
    if (mem_bytes < padding || mem_bytes - padding < raw_bytes)
        return false;
    unsigned char *base = (unsigned char *)mem + padding;
    s->storage = mem;
    s->storage_bytes = mem_bytes;
    s->nodes = base + layout.nodes;
    s->props = base + layout.props;
    s->edits = base + layout.edits;
    s->max_nodes = max_nodes;
    s->max_props = max_props;
    s->max_undo = max_undo;
    s->root_first = ZSCENE_NIL;
    s->root_last = ZSCENE_NIL;
    s->free_node = 0;
    s->free_prop = max_props ? 0 : ZSCENE_NIL;
    for (uint32_t i = 0; i < max_nodes; i++) {
        struct zscene_node n = {0};
        n.free_next = i + 1u < max_nodes ? i + 1u : ZSCENE_NIL;
        zscene_write_node(s, i, n);
    }
    for (uint32_t i = 0; i < max_props; i++) {
        struct zscene_prop p = {0};
        p.free_next = i + 1u < max_props ? i + 1u : ZSCENE_NIL;
        zscene_write_prop(s, i, p);
    }
    s->magic = ZSCENE_MAGIC;
    return true;
}
static bool zscene_continuation(unsigned char c)
{
    return c >= 0x80u && c <= 0xbfu;
}
static bool zscene_utf8_three(const unsigned char *p)
{
    unsigned char low = 0x80u;
    unsigned char high = 0xbfu;
    if (p[0] == 0xe0u)
        low = 0xa0u;
    if (p[0] == 0xedu)
        high = 0x9fu;
    return p[1] >= low && p[1] <= high && zscene_continuation(p[2]);
}
static bool zscene_utf8_four(const unsigned char *p)
{
    unsigned char low = 0x80u;
    unsigned char high = 0xbfu;
    if (p[0] == 0xf0u)
        low = 0x90u;
    if (p[0] == 0xf4u)
        high = 0x8fu;
    if (p[1] < low || p[1] > high || !zscene_continuation(p[2]))
        return false;
    return zscene_continuation(p[3]);
}
static size_t zscene_utf8_char(const unsigned char *p, size_t available)
{
    if (p[0] < 0x80u)
        return 1;
    if (p[0] >= 0xc2u && p[0] <= 0xdfu) {
        if (available < 2)
            return 0;
        return zscene_continuation(p[1]) ? 2 : 0;
    }
    if (p[0] >= 0xe0u && p[0] <= 0xefu) {
        if (available < 3)
            return 0;
        return zscene_utf8_three(p) ? 3 : 0;
    }
    if (p[0] >= 0xf0u && p[0] <= 0xf4u) {
        if (available < 4)
            return 0;
        return zscene_utf8_four(p) ? 4 : 0;
    }
    return 0;
}
static bool zscene_text_valid(const char *text, size_t max, bool name)
{
    if (!text || (name && !text[0]))
        return false;
    size_t i = 0;
    while (i < max && text[i]) {
        unsigned char c = (unsigned char)text[i];
        if (name && (c < 0x20u || c == 0x7fu))
            return false;
        size_t n = zscene_utf8_char((const unsigned char *)text + i, max - i);
        if (!n)
            return false;
        i += n;
    }
    return text[i] == '\0';
}
static bool zscene_prop_type_valid(enum zscene_prop_type type)
{
    return type >= ZSCENE_PROP_BOOL && type <= ZSCENE_PROP_STR;
}
static bool zscene_value_valid(enum zscene_prop_type type,
                               const union zscene_prop_value *value)
{
    if (!value)
        return false;
    switch (type) {
    case ZSCENE_PROP_BOOL:
    case ZSCENE_PROP_I64:
        return true;
    case ZSCENE_PROP_F32:
        return isfinite(value->f32);
    case ZSCENE_PROP_VEC3:
        return isfinite(value->vec3[0]) && isfinite(value->vec3[1]) &&
               isfinite(value->vec3[2]);
    case ZSCENE_PROP_STR:
        return zscene_text_valid(value->str, ZSCENE_PROP_STR_MAX, false);
    default:
        return false;
    }
}
static void zscene_value_copy(union zscene_prop_value *dst,
                              const union zscene_prop_value *src,
                              enum zscene_prop_type type)
{
    (void)type;
    memcpy(dst, src, sizeof *dst);
}
static bool zscene_value_equal(const union zscene_prop_value *a,
                               const union zscene_prop_value *b,
                               enum zscene_prop_type type)
{
    switch (type) {
    case ZSCENE_PROP_BOOL: return a->boolean == b->boolean;
    case ZSCENE_PROP_I64: return a->i64 == b->i64;
    case ZSCENE_PROP_F32: return a->f32 == b->f32;
    case ZSCENE_PROP_VEC3:
        return a->vec3[0] == b->vec3[0] && a->vec3[1] == b->vec3[1] &&
               a->vec3[2] == b->vec3[2];
    case ZSCENE_PROP_STR: return strcmp(a->str, b->str) == 0;
    default: return false;
    }
}
static uint32_t zscene_end_get(const struct zscene *s, uint32_t parent, bool first)
{
    if (parent == ZSCENE_NIL)
        return first ? s->root_first : s->root_last;
    struct zscene_node n = zscene_read_node(s, parent);
    return first ? n.first_child : n.last_child;
}
static void zscene_end_set(struct zscene *s, uint32_t parent, bool first,
                           uint32_t value)
{
    if (parent == ZSCENE_NIL) {
        if (first) s->root_first = value;
        else s->root_last = value;
        return;
    }
    struct zscene_node n = zscene_read_node(s, parent);
    if (first) n.first_child = value;
    else n.last_child = value;
    zscene_write_node(s, parent, n);
}
static void zscene_link_set(struct zscene *s, uint32_t i, bool next, uint32_t value)
{
    struct zscene_node n = zscene_read_node(s, i);
    if (next) n.next_sibling = value;
    else n.prev_sibling = value;
    zscene_write_node(s, i, n);
}
static void zscene_attach(struct zscene *s, uint32_t i, uint32_t parent)
{
    struct zscene_node n = zscene_read_node(s, i);
    zscene_node_t handle = zscene_handle(s, i);
    uint32_t first = zscene_end_get(s, parent, true);
    uint32_t last = zscene_end_get(s, parent, false);
    uint32_t previous = ZSCENE_NIL;
    uint32_t next = first;
    if (first != ZSCENE_NIL && handle > zscene_handle(s, last)) {
        previous = last;
        next = ZSCENE_NIL;
    } else {
        while (next != ZSCENE_NIL && zscene_handle(s, next) < handle) {
            previous = next;
            next = zscene_read_node(s, next).next_sibling;
        }
    }
    n.parent = parent;
    n.prev_sibling = previous;
    n.next_sibling = next;
    zscene_write_node(s, i, n);
    if (previous == ZSCENE_NIL)
        zscene_end_set(s, parent, true, i);
    else
        zscene_link_set(s, previous, true, i);
    if (next == ZSCENE_NIL)
        zscene_end_set(s, parent, false, i);
    else
        zscene_link_set(s, next, false, i);
}
static void zscene_detach(struct zscene *s, uint32_t i)
{
    struct zscene_node n = zscene_read_node(s, i);
    uint32_t parent = n.parent;
    if (n.prev_sibling == ZSCENE_NIL)
        zscene_end_set(s, parent, true, n.next_sibling);
    else
        zscene_link_set(s, n.prev_sibling, true, n.next_sibling);
    if (n.next_sibling == ZSCENE_NIL)
        zscene_end_set(s, parent, false, n.prev_sibling);
    else
        zscene_link_set(s, n.next_sibling, false, n.prev_sibling);
    n.parent = ZSCENE_NIL;
    n.prev_sibling = ZSCENE_NIL;
    n.next_sibling = ZSCENE_NIL;
    zscene_write_node(s, i, n);
}
static void zscene_history_clear(struct zscene *s)
{
    s->undo_len = 0;
    s->undo_pos = 0;
    s->tx_mark = 0;
}
zscene_node_t zscene_node_create(struct zscene *s, const char *name,
                                 zscene_node_t parent)
{
    if (!zscene_ok(s) || s->tx_active ||
        !zscene_text_valid(name, ZSCENE_NAME_MAX, true))
        return ZSCENE_NODE_NULL;
    uint32_t parent_i = ZSCENE_NIL;
    if (parent != ZSCENE_NODE_NULL) {
        if (!zscene_lookup(s, parent, NULL, NULL))
            return ZSCENE_NODE_NULL;
        parent_i = zscene_index(parent);
    }
    if (s->free_node == ZSCENE_NIL)
        return ZSCENE_NODE_NULL;
    uint32_t i = s->free_node;
    struct zscene_node n = zscene_read_node(s, i);
    uint32_t generation = n.generation + 1u;
    s->free_node = n.free_next;
    memset(&n, 0, sizeof n);
    n.generation = generation;
    n.alive = true;
    n.dirty = true;
    n.parent = ZSCENE_NIL;
    n.first_child = ZSCENE_NIL;
    n.last_child = ZSCENE_NIL;
    n.prev_sibling = ZSCENE_NIL;
    n.next_sibling = ZSCENE_NIL;
    n.prop_head = ZSCENE_NIL;
    n.local = zscene_identity();
    n.world = zscene_identity();
    memcpy(n.name, name, strlen(name) + 1u);
    zscene_write_node(s, i, n);
    s->live_nodes++;
    zscene_attach(s, i, parent_i);
    zscene_history_clear(s);
    return zscene_handle(s, i);
}
static void zscene_prop_release(struct zscene *s, uint32_t i)
{
    struct zscene_prop p = zscene_read_prop(s, i);
    p.used = false;
    p.free_next = s->free_prop;
    zscene_write_prop(s, i, p);
    s->free_prop = i;
    s->live_props--;
}
static bool zscene_prop_remove_raw(struct zscene *s, uint32_t owner,
                                   const char *name)
{
    struct zscene_node n = zscene_read_node(s, owner);
    uint32_t prev = ZSCENE_NIL;
    uint32_t cur = n.prop_head;
    while (cur != ZSCENE_NIL) {
        struct zscene_prop p = zscene_read_prop(s, cur);
        if (strcmp(p.name, name) == 0) {
            if (prev == ZSCENE_NIL) {
                n.prop_head = p.next;
                zscene_write_node(s, owner, n);
            } else {
                struct zscene_prop before = zscene_read_prop(s, prev);
                before.next = p.next;
                zscene_write_prop(s, prev, before);
            }
            zscene_prop_release(s, cur);
            return true;
        }
        prev = cur;
        cur = p.next;
    }
    return false;
}
static void zscene_node_release(struct zscene *s, uint32_t i)
{
    struct zscene_node n = zscene_read_node(s, i);
    while (n.prop_head != ZSCENE_NIL) {
        struct zscene_prop p = zscene_read_prop(s, n.prop_head);
        uint32_t next = p.next;
        uint32_t head = n.prop_head;
        n.prop_head = next;
        zscene_prop_release(s, head);
    }
    n.alive = false;
    if (n.generation == UINT32_MAX) {
        n.generation = 0;
    } else {
        n.generation++;
        n.free_next = s->free_node;
        s->free_node = i;
    }
    zscene_write_node(s, i, n);
    s->live_nodes--;
}
bool zscene_node_destroy(struct zscene *s, zscene_node_t node)
{
    if (!zscene_lookup(s, node, NULL, NULL) || s->tx_active)
        return false;
    uint32_t root_i = zscene_index(node);
    zscene_detach(s, root_i);
    uint32_t current = root_i;
    for (;;) {
        struct zscene_node n = zscene_read_node(s, current);
        if (n.first_child != ZSCENE_NIL) {
            current = n.first_child;
            continue;
        }
        uint32_t parent = n.parent;
        uint32_t next = n.next_sibling;
        if (current != root_i)
            zscene_detach(s, current);
        zscene_node_release(s, current);
        if (current == root_i)
            break;
        current = next == ZSCENE_NIL ? parent : next;
    }
    zscene_history_clear(s);
    return true;
}
static bool zscene_edit_reserve(struct zscene *s, struct zscene_edit *e,
                                bool *record)
{
    *record = false;
    memset(e, 0, sizeof *e);
    if (!s->tx_active && s->max_undo == 0)
        return true;
    s->undo_len = s->undo_pos;
    if (s->undo_len == s->max_undo)
        return false;
    e->group_start = !s->tx_active || s->undo_len == s->tx_mark;
    e->group_end = !s->tx_active;
    *record = true;
    return true;
}
static void zscene_edit_finish(struct zscene *s, const struct zscene_edit *e,
                               bool record)
{
    if (!record)
        return;
    zscene_write_edit(s, s->undo_len, *e);
    s->undo_len++;
    s->undo_pos = s->undo_len;
}
static bool zscene_reparent_raw(struct zscene *s, zscene_node_t node,
                                zscene_node_t parent)
{
    if (!zscene_lookup(s, node, NULL, NULL))
        return false;
    if (parent != ZSCENE_NODE_NULL && !zscene_lookup(s, parent, NULL, NULL))
        return false;
    uint32_t i = zscene_index(node);
    uint32_t parent_i = parent == ZSCENE_NODE_NULL ? ZSCENE_NIL
                                                   : zscene_index(parent);
    zscene_detach(s, i);
    zscene_attach(s, i, parent_i);
    struct zscene_node n = zscene_read_node(s, i);
    n.dirty = true;
    zscene_write_node(s, i, n);
    return true;
}
bool zscene_node_reparent(struct zscene *s, zscene_node_t node,
                          zscene_node_t new_parent)
{
    struct zscene_node n;
    if (!zscene_lookup(s, node, NULL, &n))
        return false;
    if (new_parent != ZSCENE_NODE_NULL &&
        !zscene_lookup(s, new_parent, NULL, NULL))
        return false;
    zscene_node_t old_parent = zscene_handle(s, n.parent);
    if (old_parent == new_parent)
        return true;
    uint32_t ancestor = new_parent == ZSCENE_NODE_NULL ? ZSCENE_NIL
                                                       : zscene_index(new_parent);
    while (ancestor != ZSCENE_NIL) {
        if (ancestor == zscene_index(node))
            return false;
        ancestor = zscene_read_node(s, ancestor).parent;
    }
    struct zscene_edit edit;
    bool record;
    if (!zscene_edit_reserve(s, &edit, &record))
        return false;
    if (record) {
        edit.kind = ZSCENE_EDIT_PARENT;
        edit.node = node;
        edit.data.parent.before = old_parent;
        edit.data.parent.after = new_parent;
    }
    bool changed = zscene_reparent_raw(s, node, new_parent);
    if (changed)
        zscene_edit_finish(s, &edit, record);
    return changed;
}
static bool zscene_quat_scale(const float q[4], double *m, double scaled[4],
                              double *norm)
{
    *m = 0.0;
    for (size_t i = 0; i < 4; i++) {
        double a = fabs((double)q[i]);
        if (a > *m)
            *m = a;
    }
    if (!(*m > 0.0) || !isfinite(*m))
        return false;
    *norm = 0.0;
    for (size_t i = 0; i < 4; i++) {
        scaled[i] = (double)q[i] / *m;
        *norm += scaled[i] * scaled[i];
    }
    return *norm > 0.0 && isfinite(*norm);
}
static bool zscene_quat_normalize(float q[4])
{
    double scale = 0.0;
    double norm = 0.0;
    double scaled[4];
    if (!zscene_quat_scale(q, &scale, scaled, &norm))
        return false;
    double inverse = 1.0 / sqrt(norm);
    for (size_t i = 0; i < 4; i++) {
        double v = scaled[i] * inverse;
        if (!isfinite(v))
            return false;
        q[i] = (float)v;
        if (!isfinite(q[i]))
            return false;
    }
    return true;
}
static bool zscene_trs_finite(const struct zscene_trs *trs)
{
    for (size_t i = 0; i < 3; i++)
        if (!isfinite(trs->pos[i]) || !isfinite(trs->scale[i]))
            return false;
    for (size_t i = 0; i < 4; i++)
        if (!isfinite(trs->rot[i]))
            return false;
    return true;
}
static bool zscene_trs_read(struct zscene_trs *trs, const float pos[3],
                            const float rot[4], const float scale[3])
{
    if (!pos || !rot || !scale)
        return false;
    memcpy(trs->pos, pos, sizeof(trs->pos));
    memcpy(trs->rot, rot, sizeof(trs->rot));
    memcpy(trs->scale, scale, sizeof(trs->scale));
    return zscene_trs_finite(trs) && zscene_quat_normalize(trs->rot);
}
static bool zscene_trs_same(const struct zscene_trs *a,
                            const struct zscene_trs *b)
{
    for (size_t i = 0; i < 3; i++)
        if (a->pos[i] != b->pos[i] || a->scale[i] != b->scale[i])
            return false;
    for (size_t i = 0; i < 4; i++)
        if (a->rot[i] != b->rot[i])
            return false;
    return true;
}
static void zscene_trs_export(const struct zscene_trs *trs, float pos[3],
                              float rot[4], float scale[3])
{
    memcpy(pos, trs->pos, sizeof(trs->pos));
    memcpy(rot, trs->rot, sizeof(trs->rot));
    memcpy(scale, trs->scale, sizeof(trs->scale));
}
bool zscene_node_set_local_trs(struct zscene *s, zscene_node_t node,
                               const float pos[3], const float rot_quat[4],
                               const float scale[3])
{
    struct zscene_node n;
    uint32_t index;
    struct zscene_trs after;
    if (!zscene_lookup(s, node, &index, &n) ||
        !zscene_trs_read(&after, pos, rot_quat, scale))
        return false;
    if (zscene_trs_same(&n.local, &after))
        return true;
    struct zscene_edit edit;
    bool record;
    if (!zscene_edit_reserve(s, &edit, &record))
        return false;
    if (record) {
        edit.kind = ZSCENE_EDIT_TRS;
        edit.node = node;
        edit.data.trs.before = n.local;
        edit.data.trs.after = after;
    }
    n.local = after;
    n.dirty = true;
    zscene_write_node(s, index, n);
    zscene_edit_finish(s, &edit, record);
    return true;
}
bool zscene_node_get_local_trs(const struct zscene *s, zscene_node_t node,
                               float pos[3], float rot[4], float scale[3])
{
    struct zscene_node n;
    if (!zscene_lookup(s, node, NULL, &n) || !pos || !rot || !scale)
        return false;
    zscene_trs_export(&n.local, pos, rot, scale);
    return true;
}
bool zscene_node_get_world_trs(const struct zscene *s, zscene_node_t node,
                               float pos[3], float rot[4], float scale[3])
{
    struct zscene_node n;
    if (!zscene_lookup(s, node, NULL, &n) || !pos || !rot || !scale)
        return false;
    zscene_trs_export(&n.world, pos, rot, scale);
    return true;
}
uint32_t zscene_node_count(const struct zscene *s)
{
    return zscene_ok(s) ? s->live_nodes : 0;
}
bool zscene_node_exists(const struct zscene *s, zscene_node_t node)
{
    return zscene_lookup(s, node, NULL, NULL);
}
const char *zscene_node_name(const struct zscene *s, zscene_node_t node)
{
    uint32_t index;
    if (!zscene_lookup(s, node, &index, NULL))
        return NULL;
    size_t name_at = offsetof(struct zscene_node, name);
    return (const char *)(zscene_slot_c(s->nodes, index, sizeof(struct zscene_node)) +
                          name_at);
}
zscene_node_t zscene_node_parent(const struct zscene *s, zscene_node_t node)
{
    struct zscene_node n;
    if (!zscene_lookup(s, node, NULL, &n))
        return ZSCENE_NODE_NULL;
    return zscene_handle(s, n.parent);
}
zscene_node_t zscene_node_first_child(const struct zscene *s, zscene_node_t node)
{
    struct zscene_node n;
    if (!zscene_lookup(s, node, NULL, &n))
        return ZSCENE_NODE_NULL;
    return zscene_handle(s, n.first_child);
}
zscene_node_t zscene_node_next_sibling(const struct zscene *s, zscene_node_t node)
{
    struct zscene_node n;
    if (!zscene_lookup(s, node, NULL, &n))
        return ZSCENE_NODE_NULL;
    return zscene_handle(s, n.next_sibling);
}
static void zscene_quat_rotate(const float q[4], const float v[3], float out[3])
{
    float tx = 2.0f * (q[1] * v[2] - q[2] * v[1]);
    float ty = 2.0f * (q[2] * v[0] - q[0] * v[2]);
    float tz = 2.0f * (q[0] * v[1] - q[1] * v[0]);
    out[0] = v[0] + q[3] * tx + q[1] * tz - q[2] * ty;
    out[1] = v[1] + q[3] * ty + q[2] * tx - q[0] * tz;
    out[2] = v[2] + q[3] * tz + q[0] * ty - q[1] * tx;
}
static void zscene_quat_multiply(const float a[4], const float b[4], float out[4])
{
    out[0] = a[3] * b[0] + a[0] * b[3] + a[1] * b[2] - a[2] * b[1];
    out[1] = a[3] * b[1] - a[0] * b[2] + a[1] * b[3] + a[2] * b[0];
    out[2] = a[3] * b[2] + a[0] * b[1] - a[1] * b[0] + a[2] * b[3];
    out[3] = a[3] * b[3] - a[0] * b[0] - a[1] * b[1] - a[2] * b[2];
}
static bool zscene_compose(const struct zscene_trs *parent,
                           const struct zscene_trs *local,
                           struct zscene_trs *world)
{
    float scaled[3];
    for (size_t i = 0; i < 3; i++) {
        scaled[i] = parent->scale[i] * local->pos[i];
        world->scale[i] = parent->scale[i] * local->scale[i];
    }
    float rotated[3];
    zscene_quat_rotate(parent->rot, scaled, rotated);
    for (size_t i = 0; i < 3; i++)
        world->pos[i] = parent->pos[i] + rotated[i];
    zscene_quat_multiply(parent->rot, local->rot, world->rot);
    return zscene_trs_finite(world) && zscene_quat_normalize(world->rot);
}
static void zscene_mark_children_dirty(struct zscene *s, uint32_t parent)
{
    uint32_t child = zscene_read_node(s, parent).first_child;
    while (child != ZSCENE_NIL) {
        struct zscene_node n = zscene_read_node(s, child);
        n.dirty = true;
        zscene_write_node(s, child, n);
        child = n.next_sibling;
    }
}
static bool zscene_world_enter(struct zscene *s, uint32_t i, bool parent_changed)
{
    struct zscene_node n = zscene_read_node(s, i);
    if (!n.dirty && !parent_changed && n.world_valid) {
        n.walk_changed = false;
        zscene_write_node(s, i, n);
        return true;
    }
    struct zscene_trs world = n.local;
    if (n.parent != ZSCENE_NIL) {
        struct zscene_node parent = zscene_read_node(s, n.parent);
        if (!zscene_compose(&parent.world, &n.local, &world)) {
            n.dirty = true;
            zscene_write_node(s, i, n);
            return false;
        }
    }
    n.walk_changed = !n.world_valid || !zscene_trs_same(&n.world, &world);
    n.world = world;
    n.world_valid = true;
    zscene_mark_children_dirty(s, i);
    n.dirty = false;
    zscene_write_node(s, i, n);
    return true;
}
static void zscene_visit_clear(struct zscene *s)
{
    for (uint32_t i = 0; i < s->max_nodes; i++) {
        struct zscene_node n = zscene_read_node(s, i);
        n.visit = 0;
        zscene_write_node(s, i, n);
    }
}

bool zscene_update_world_transforms(struct zscene *s)
{
    if (!zscene_ok(s))
        return false;
    zscene_visit_clear(s);
    uint32_t current = s->root_first;
    bool parent_changed = false;
    bool ok = true;
    while (current != ZSCENE_NIL) {
        struct zscene_node n = zscene_read_node(s, current);
        if (n.visit == 0) {
            if (!zscene_world_enter(s, current, parent_changed)) {
                ok = false;
                break;
            }
            n = zscene_read_node(s, current);
            n.visit = 1;
            zscene_write_node(s, current, n);
            if (n.first_child != ZSCENE_NIL) {
                if (zscene_read_node(s, n.first_child).visit != 0) {
                    ok = false;
                    break;
                }
                parent_changed = n.walk_changed;
                current = n.first_child;
                continue;
            }
        }
        n.visit = 2;
        zscene_write_node(s, current, n);
        if (n.next_sibling != ZSCENE_NIL) {
            if (zscene_read_node(s, n.next_sibling).visit != 0) {
                ok = false;
                break;
            }
            parent_changed = false;
            if (n.parent != ZSCENE_NIL)
                parent_changed = zscene_read_node(s, n.parent).walk_changed;
            current = n.next_sibling;
            continue;
        }
        current = n.parent;
    }
    for (uint32_t i = 0; i < s->max_nodes; i++) {
        struct zscene_node n = zscene_read_node(s, i);
        if (n.alive && n.visit != 2)
            ok = false;
    }
    zscene_visit_clear(s);
    return ok;
}
static bool zscene_prop_find(const struct zscene *s, uint32_t owner,
                             const char *name, uint32_t *index,
                             struct zscene_prop *out)
{
    uint32_t i = zscene_read_node(s, owner).prop_head;
    while (i != ZSCENE_NIL) {
        struct zscene_prop p = zscene_read_prop(s, i);
        if (strcmp(p.name, name) == 0) {
            if (index)
                *index = i;
            if (out)
                *out = p;
            return true;
        }
        i = p.next;
    }
    return false;
}
static bool zscene_prop_insert_raw(struct zscene *s, uint32_t owner,
                                   const char *name, enum zscene_prop_type type,
                                   const union zscene_prop_value *value)
{
    if (s->free_prop == ZSCENE_NIL)
        return false;
    uint32_t i = s->free_prop;
    struct zscene_prop p = zscene_read_prop(s, i);
    s->free_prop = p.free_next;
    memset(&p, 0, sizeof p);
    p.used = true;
    p.owner = owner;
    p.type = type;
    memcpy(p.name, name, strlen(name) + 1u);
    zscene_value_copy(&p.value, value, type);
    struct zscene_node owner_node = zscene_read_node(s, owner);
    uint32_t prev = ZSCENE_NIL;
    uint32_t cur = owner_node.prop_head;
    while (cur != ZSCENE_NIL) {
        struct zscene_prop link = zscene_read_prop(s, cur);
        if (strcmp(link.name, name) >= 0)
            break;
        prev = cur;
        cur = link.next;
    }
    p.next = cur;
    zscene_write_prop(s, i, p);
    if (prev == ZSCENE_NIL) {
        owner_node.prop_head = i;
        zscene_write_node(s, owner, owner_node);
    } else {
        struct zscene_prop before = zscene_read_prop(s, prev);
        before.next = i;
        zscene_write_prop(s, prev, before);
    }
    s->live_props++;
    return true;
}
static void zscene_snapshot(struct zscene_prop_snapshot *snapshot,
                            const struct zscene_prop *p)
{
    snapshot->exists = p != NULL;
    if (!p)
        return;
    snapshot->type = p->type;
    zscene_value_copy(&snapshot->value, &p->value, p->type);
}

bool zscene_prop_set(struct zscene *s, zscene_node_t node, const char *name,
                     enum zscene_prop_type type,
                     const union zscene_prop_value *value)
{
    if (!zscene_lookup(s, node, NULL, NULL) ||
        !zscene_text_valid(name, ZSCENE_PROP_NAME_MAX, true) ||
        !zscene_value_valid(type, value))
        return false;
    uint32_t owner = zscene_index(node);
    uint32_t existing_i = 0;
    struct zscene_prop existing;
    bool found = zscene_prop_find(s, owner, name, &existing_i, &existing);
    if (found && existing.type != type)
        return false;
    if (found && zscene_value_equal(&existing.value, value, type))
        return true;
    if (!found && s->free_prop == ZSCENE_NIL)
        return false;
    struct zscene_edit edit;
    bool record;
    if (!zscene_edit_reserve(s, &edit, &record))
        return false;
    if (record) {
        edit.kind = ZSCENE_EDIT_PROP;
        edit.node = node;
        memcpy(edit.data.prop.name, name, strlen(name) + 1u);
        zscene_snapshot(&edit.data.prop.before, found ? &existing : NULL);
        edit.data.prop.after.exists = true;
        edit.data.prop.after.type = type;
        zscene_value_copy(&edit.data.prop.after.value, value, type);
    }
    if (found) {
        zscene_value_copy(&existing.value, value, type);
        zscene_write_prop(s, existing_i, existing);
    } else {
        zscene_prop_insert_raw(s, owner, name, type, value);
    }
    zscene_edit_finish(s, &edit, record);
    return true;
}

bool zscene_prop_get(const struct zscene *s, zscene_node_t node,
                     const char *name, enum zscene_prop_type expected,
                     union zscene_prop_value *out)
{
    if (!zscene_lookup(s, node, NULL, NULL) || !out ||
        !zscene_prop_type_valid(expected) ||
        !zscene_text_valid(name, ZSCENE_PROP_NAME_MAX, true))
        return false;
    struct zscene_prop p;
    if (!zscene_prop_find(s, zscene_index(node), name, NULL, &p) ||
        p.type != expected)
        return false;
    zscene_value_copy(out, &p.value, p.type);
    return true;
}

bool zscene_prop_remove(struct zscene *s, zscene_node_t node,
                        const char *name)
{
    if (!zscene_lookup(s, node, NULL, NULL) ||
        !zscene_text_valid(name, ZSCENE_PROP_NAME_MAX, true))
        return false;
    uint32_t owner = zscene_index(node);
    struct zscene_prop existing;
    if (!zscene_prop_find(s, owner, name, NULL, &existing))
        return false;
    struct zscene_edit edit;
    bool record;
    if (!zscene_edit_reserve(s, &edit, &record))
        return false;
    if (record) {
        edit.kind = ZSCENE_EDIT_PROP;
        edit.node = node;
        memcpy(edit.data.prop.name, name, strlen(name) + 1u);
        zscene_snapshot(&edit.data.prop.before, &existing);
        edit.data.prop.after.exists = false;
    }
    zscene_prop_remove_raw(s, owner, name);
    zscene_edit_finish(s, &edit, record);
    return true;
}
static bool zscene_prop_apply(struct zscene *s, zscene_node_t node,
                              const char *name,
                              const struct zscene_prop_snapshot *snapshot)
{
    uint32_t owner = zscene_index(node);
    if (!snapshot->exists)
        return zscene_prop_remove_raw(s, owner, name);
    uint32_t index;
    struct zscene_prop p;
    if (zscene_prop_find(s, owner, name, &index, &p)) {
        p.type = snapshot->type;
        zscene_value_copy(&p.value, &snapshot->value, snapshot->type);
        zscene_write_prop(s, index, p);
        return true;
    }
    return zscene_prop_insert_raw(s, owner, name, snapshot->type,
                                  &snapshot->value);
}
static bool zscene_edit_apply(struct zscene *s, const struct zscene_edit *e,
                              bool before)
{
    uint32_t index;
    struct zscene_node n;
    if (!zscene_lookup(s, e->node, &index, &n))
        return false;
    if (e->kind == ZSCENE_EDIT_TRS) {
        n.local = before ? e->data.trs.before : e->data.trs.after;
        n.dirty = true;
        zscene_write_node(s, index, n);
        return true;
    }
    if (e->kind == ZSCENE_EDIT_PARENT) {
        zscene_node_t parent = before ? e->data.parent.before : e->data.parent.after;
        return zscene_reparent_raw(s, e->node, parent);
    }
    const struct zscene_prop_snapshot *snapshot = before ? &e->data.prop.before
                                                         : &e->data.prop.after;
    return zscene_prop_apply(s, e->node, e->data.prop.name, snapshot);
}

bool zscene_tx_begin(struct zscene *s)
{
    if (!zscene_ok(s) || s->tx_active || !s->max_undo)
        return false;
    s->tx_active = true;
    s->tx_mark = s->undo_pos;
    return true;
}

bool zscene_tx_commit(struct zscene *s)
{
    if (!zscene_ok(s) || !s->tx_active)
        return false;
    if (s->undo_pos != s->tx_mark) {
        struct zscene_edit e = zscene_read_edit(s, s->undo_len - 1u);
        e.group_end = true;
        zscene_write_edit(s, s->undo_len - 1u, e);
    }
    s->tx_active = false;
    return true;
}

bool zscene_tx_rollback(struct zscene *s)
{
    if (!zscene_ok(s) || !s->tx_active)
        return false;
    if (s->undo_pos == s->tx_mark) {
        s->tx_active = false;
        return true;
    }
    for (uint32_t i = s->undo_len; i > s->tx_mark; i--) {
        struct zscene_edit e = zscene_read_edit(s, i - 1u);
        if (!zscene_edit_apply(s, &e, true))
            return false;
    }
    s->undo_len = s->tx_mark;
    s->undo_pos = s->tx_mark;
    s->tx_active = false;
    return true;
}

bool zscene_undo(struct zscene *s)
{
    if (!zscene_ok(s) || s->tx_active || !s->undo_pos)
        return false;
    uint32_t start = s->undo_pos - 1u;
    while (!zscene_read_edit(s, start).group_start)
        start--;
    for (uint32_t i = s->undo_pos; i > start; i--) {
        struct zscene_edit e = zscene_read_edit(s, i - 1u);
        if (!zscene_edit_apply(s, &e, true))
            return false;
    }
    s->undo_pos = start;
    return true;
}

bool zscene_redo(struct zscene *s)
{
    if (!zscene_ok(s) || s->tx_active || s->undo_pos == s->undo_len)
        return false;
    uint32_t end = s->undo_pos;
    while (!zscene_read_edit(s, end).group_end)
        end++;
    for (uint32_t i = s->undo_pos; i <= end; i++) {
        struct zscene_edit e = zscene_read_edit(s, i);
        if (!zscene_edit_apply(s, &e, false))
            return false;
    }
    s->undo_pos = end + 1u;
    return true;
}
static void zscene_json_write(struct zscene_json *json, const char *text,
                              size_t n)
{
    if (!json->ok)
        return;
    if (n > json->cap - 1u - json->len) {
        json->ok = false;
        return;
    }
    memcpy(json->buf + json->len, text, n);
    json->len += n;
    json->buf[json->len] = '\0';
}
static void zscene_json_text(struct zscene_json *json, const char *text)
{
    zscene_json_write(json, text, strlen(text));
}
static void zscene_json_char(struct zscene_json *json, char c)
{
    zscene_json_write(json, &c, 1);
}
static void zscene_json_string(struct zscene_json *json, const char *text)
{
    static const char hex[] = "0123456789abcdef";
    zscene_json_char(json, '"');
    for (size_t i = 0; text[i]; i++) {
        unsigned char c = (unsigned char)text[i];
        switch (c) {
        case '"': zscene_json_text(json, "\\\""); break;
        case '\\': zscene_json_text(json, "\\\\"); break;
        case '\b': zscene_json_text(json, "\\b"); break;
        case '\f': zscene_json_text(json, "\\f"); break;
        case '\n': zscene_json_text(json, "\\n"); break;
        case '\r': zscene_json_text(json, "\\r"); break;
        case '\t': zscene_json_text(json, "\\t"); break;
        default:
            if (c < 0x20u) {
                char escape[6] = {'\\', 'u', '0', '0', hex[c >> 4], hex[c & 15u]};
                zscene_json_write(json, escape, sizeof(escape));
            } else {
                zscene_json_char(json, (char)c);
            }
            break;
        }
    }
    zscene_json_char(json, '"');
}
static void zscene_json_handle(struct zscene_json *json, zscene_node_t node)
{
    if (node == ZSCENE_NODE_NULL) {
        zscene_json_text(json, "null");
        return;
    }
    char text[32];
    int n = snprintf(text, sizeof(text), "\"%016" PRIx64 "\"", node);
    if (n < 0 || (size_t)n >= sizeof(text)) {
        json->ok = false;
        return;
    }
    zscene_json_write(json, text, (size_t)n);
}
static int zscene_dec_exp(double *mag)
{
    int exp10 = 0;
    while (*mag >= 10.0 && exp10 < 400) { *mag /= 10.0; exp10++; }
    while (*mag < 1.0 && exp10 > -46) { *mag *= 10.0; exp10--; }
    return exp10;
}
static uint64_t zscene_round9(double mag, int *exp10)
{
    uint64_t digits = (uint64_t)(mag * 1.0e8 + 0.5);
    if (digits < 1000000000ull) return digits;
    (*exp10)++;
    return 100000000ull;
}
static int zscene_digit_last(char digs[9], uint64_t digits)
{
    for (int i = 8; i >= 0; i--) {
        digs[i] = (char)('0' + (int)(digits % 10ull));
        digits /= 10ull;
    }
    int last = 8;
    while (last > 0 && digs[last] == '0') last--;
    return last;
}
static size_t zscene_put_exp(char *out, size_t n, int exp10)
{
    out[n++] = 'e';
    out[n++] = exp10 < 0 ? '-' : '+';
    if (exp10 < 0) exp10 = -exp10;
    if (exp10 >= 100) out[n++] = (char)('0' + exp10 / 100);
    out[n++] = (char)('0' + (exp10 / 10) % 10);
    out[n++] = (char)('0' + exp10 % 10);
    return n;
}
static size_t zscene_write_sci(char *out, size_t n, const char *digs, int last,
                               int exp10)
{
    out[n++] = digs[0];
    if (last > 0) {
        out[n++] = '.';
        for (int i = 1; i <= last; i++) out[n++] = digs[i];
    }
    return zscene_put_exp(out, n, exp10);
}
static size_t zscene_write_fix(char *out, size_t n, const char *digs, int last,
                               int exp10)
{
    if (exp10 < 0) {
        out[n++] = '0';
        out[n++] = '.';
        for (int z = 0; z < -exp10 - 1; z++) out[n++] = '0';
        for (int i = 0; i <= last; i++) out[n++] = digs[i];
        return n;
    }
    for (int i = 0; i < exp10 + 1; i++)
        out[n++] = i <= last ? digs[i] : '0';
    if (last <= exp10) return n;
    out[n++] = '.';
    for (int i = exp10 + 1; i <= last; i++) out[n++] = digs[i];
    return n;
}
static size_t zscene_format_g(char *out, size_t cap, double value)
{
    char tmp[64];
    size_t n = 0;
    if (!isfinite(value) || cap < 2) return 0;
    if (value == 0.0) {
        if (signbit(value)) tmp[n++] = '-';
        tmp[n++] = '0';
        tmp[n] = '\0';
        if (n >= cap) return 0;
        memcpy(out, tmp, n + 1u);
        return n;
    }
    double mag = fabs(value);
    int exp10 = zscene_dec_exp(&mag);
    if (signbit(value)) tmp[n++] = '-';
    if (mag < 1.0) {
        memcpy(out, "0", 2);
        return 1;
    }
    char digs[9];
    int last = zscene_digit_last(digs, zscene_round9(mag, &exp10));
    if (exp10 < -4 || exp10 >= 9)
        n = zscene_write_sci(tmp, n, digs, last, exp10);
    else
        n = zscene_write_fix(tmp, n, digs, last, exp10);
    if (n == 0 || n >= sizeof tmp || n >= cap) return 0;
    tmp[n] = '\0';
    memcpy(out, tmp, n + 1u);
    return n;
}
static void zscene_json_float(struct zscene_json *json, float value)
{
    char text[64];
    size_t n = zscene_format_g(text, sizeof text, (double)value);
    if (!n) {
        json->ok = false;
        return;
    }
    zscene_json_write(json, text, n);
}
static void zscene_json_floats(struct zscene_json *json, const float *values,
                               size_t count)
{
    zscene_json_char(json, '[');
    for (size_t i = 0; i < count; i++) {
        if (i)
            zscene_json_char(json, ',');
        zscene_json_float(json, values[i]);
    }
    zscene_json_char(json, ']');
}
static void zscene_json_trs(struct zscene_json *json, const struct zscene_trs *trs)
{
    zscene_json_text(json, "{\"position\":");
    zscene_json_floats(json, trs->pos, 3);
    zscene_json_text(json, ",\"rotation\":");
    zscene_json_floats(json, trs->rot, 4);
    zscene_json_text(json, ",\"scale\":");
    zscene_json_floats(json, trs->scale, 3);
    zscene_json_char(json, '}');
}
static const char *zscene_prop_type_name(enum zscene_prop_type type)
{
    switch (type) {
    case ZSCENE_PROP_BOOL: return "bool";
    case ZSCENE_PROP_I64: return "i64";
    case ZSCENE_PROP_F32: return "f32";
    case ZSCENE_PROP_VEC3: return "vec3";
    case ZSCENE_PROP_STR: return "str";
    default: return "invalid";
    }
}
static void zscene_json_prop_value(struct zscene_json *json,
                                   const struct zscene_prop *p)
{
    char text[64];
    switch (p->type) {
    case ZSCENE_PROP_BOOL:
        zscene_json_text(json, p->value.boolean ? "true" : "false");
        break;
    case ZSCENE_PROP_I64: {
        int n = snprintf(text, sizeof(text), "%" PRIi64, p->value.i64);
        if (n < 0 || (size_t)n >= sizeof(text))
            json->ok = false;
        else
            zscene_json_write(json, text, (size_t)n);
        break;
    }
    case ZSCENE_PROP_F32:
        zscene_json_float(json, p->value.f32);
        break;
    case ZSCENE_PROP_VEC3:
        zscene_json_floats(json, p->value.vec3, 3);
        break;
    case ZSCENE_PROP_STR:
        zscene_json_string(json, p->value.str);
        break;
    default:
        json->ok = false;
        break;
    }
}
static void zscene_json_properties(struct zscene_json *json,
                                   const struct zscene *s, uint32_t owner)
{
    zscene_json_text(json, ",\"properties\":[");
    uint32_t i = zscene_read_node(s, owner).prop_head;
    bool first = true;
    while (i != ZSCENE_NIL) {
        struct zscene_prop p = zscene_read_prop(s, i);
        if (!p.used || p.owner != owner) {
            json->ok = false;
            return;
        }
        if (!first)
            zscene_json_char(json, ',');
        first = false;
        zscene_json_text(json, "{\"name\":");
        zscene_json_string(json, p.name);
        zscene_json_text(json, ",\"type\":");
        zscene_json_string(json, zscene_prop_type_name(p.type));
        zscene_json_text(json, ",\"value\":");
        zscene_json_prop_value(json, &p);
        zscene_json_char(json, '}');
        i = p.next;
    }
    zscene_json_char(json, ']');
}
static void zscene_json_node_open(struct zscene_json *json,
                                  const struct zscene *s, uint32_t i)
{
    struct zscene_node n = zscene_read_node(s, i);
    zscene_json_text(json, "{\"handle\":");
    zscene_json_handle(json, zscene_handle(s, i));
    zscene_json_text(json, ",\"name\":");
    zscene_json_string(json, n.name);
    zscene_json_text(json, ",\"parent\":");
    zscene_json_handle(json, zscene_handle(s, n.parent));
    zscene_json_text(json, ",\"local\":");
    zscene_json_trs(json, &n.local);
    zscene_json_text(json, ",\"world\":");
    zscene_json_trs(json, &n.world);
    zscene_json_properties(json, s, i);
    zscene_json_text(json, ",\"children\":[");
}
static void zscene_json_tree(struct zscene_json *json, const struct zscene *s,
                             uint32_t root, bool single)
{
    uint32_t current = root;
    bool done = current == ZSCENE_NIL;
    while (!done && json->ok) {
        zscene_json_node_open(json, s, current);
        uint32_t child = zscene_read_node(s, current).first_child;
        if (child != ZSCENE_NIL) {
            current = child;
            continue;
        }
        zscene_json_text(json, "]}");
        for (;;) {
            if (single && current == root) {
                done = true;
                break;
            }
            uint32_t next = zscene_read_node(s, current).next_sibling;
            if (next != ZSCENE_NIL) {
                zscene_json_char(json, ',');
                current = next;
                break;
            }
            uint32_t parent = zscene_read_node(s, current).parent;
            if (parent == ZSCENE_NIL) {
                done = true;
                break;
            }
            zscene_json_text(json, "]}");
            current = parent;
        }
    }
}

bool zscene_inspect_json(const struct zscene *s, zscene_node_t root_or_null,
                         char *buf, size_t cap, size_t *out_len)
{
    if (out_len)
        *out_len = 0;
    if (buf && cap)
        buf[0] = '\0';
    if (!zscene_ok(s) || !buf || !cap || !out_len)
        return false;
    bool single = root_or_null != ZSCENE_NODE_NULL;
    if (single && !zscene_lookup(s, root_or_null, NULL, NULL))
        return false;
    struct zscene_json json = {buf, cap, 0, true};
    zscene_json_text(&json, single ? "{\"root\":" : "{\"roots\":[");
    uint32_t root = single ? zscene_index(root_or_null) : s->root_first;
    zscene_json_tree(&json, s, root, single);
    zscene_json_text(&json, single ? "}" : "]}");
    if (!json.ok) {
        buf[0] = '\0';
        return false;
    }
    *out_len = json.len;
    return true;
}
