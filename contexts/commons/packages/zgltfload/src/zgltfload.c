/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zgltfload/zgltfload.h"
#include <float.h>
#include <string.h>

static_assert(sizeof(float) == 4 && FLT_RADIX == 2 && FLT_MANT_DIG == 24 && FLT_MAX_EXP == 128);
static_assert(SIZE_MAX >= UINT32_MAX);

enum { U8 = 5121, U16 = 5123, U32 = 5125, F32 = 5126 };
static uint32_t le(const uint8_t *p, size_t n) {
    uint32_t v = 0;
    for (size_t i = 0; i < n; ++i) v |= (uint32_t)p[i] << (8 * i);
    return v;
}
static bool split_chunks(const uint8_t *buf, size_t len, zglb_container *out) {
    size_t at = 12;
    for (unsigned n = 0; at < len; ++n) {
        if (n >= 2 || len - at < 8) return false;
        size_t size = le(buf + at, 4);
        uint32_t kind = le(buf + at + 4, 4);
        at += 8;
        if (size % 4 != 0 || size > len - at) return false;
        if (kind != (n == 0 ? 0x4E4F534Au : 0x004E4942u)) return false;
        if (n == 0) out->json = buf + at, out->json_len = size;
        else out->bin = buf + at, out->bin_len = size;
        at += size;
    }
    return out->json_len != 0;
}

bool zglb_parse_container(const uint8_t *buf, size_t len, zglb_container *out) {
    if (!out) return false;
    memset(out, 0, sizeof(*out));
    bool ok = buf && len >= 12 && le(buf, 4) == 0x46546C67u && le(buf + 4, 4) == 2 &&
              le(buf + 8, 4) == len && split_chunks(buf, len, out);
    if (!ok) memset(out, 0, sizeof(*out));
    return ok;
}

typedef struct { const uint8_t *p, *end; bool bad; unsigned depth; } cursor;
typedef struct { const uint8_t *p; size_t len; bool escaped; } text;
static int peek(cursor *c) {
    while (c->p < c->end && *c->p && strchr(" \t\r\n", *c->p)) ++c->p;
    return c->bad || c->p >= c->end ? -1 : *c->p;
}
static bool take(cursor *c, int ch) {
    if (peek(c) != ch) {
        c->bad = true;
        return false;
    }
    ++c->p;
    if ((ch == '{' || ch == '[') && ++c->depth > ZGLB_MAX_DEPTH) c->bad = true;
    return !c->bad;
}
static bool escape(cursor *c) {
    if (c->p == c->end) return false;
    int ch = *c->p++;
    if (ch != 'u') return ch && strchr("\"\\/bfnrt", ch);
    for (unsigned i = 0; i < 4; ++i) {
        if (c->p == c->end || !*c->p || !strchr("0123456789abcdefABCDEF", *c->p))
            return false;
        ++c->p;
    }
    return true;
}

static bool utf8_tail(cursor *c, unsigned lead) {
    if (lead < 0xc2 || lead > 0xf4) return false;
    unsigned n = lead < 0xe0 ? 1 : lead < 0xf0 ? 2 : 3;
    unsigned value = lead & (0x3fu >> n);
    static const unsigned minimum[] = {0, 0x80, 0x800, 0x10000};
    for (unsigned i = 0; i < n; ++i) {
        if (c->p == c->end || (*c->p & 0xc0) != 0x80) return false;
        value = value * 64 + (*c->p++ & 63);
    }
    return value >= minimum[n] && value <= 0x10ffff && (value < 0xd800 || value > 0xdfff);
}

static text string(cursor *c) {
    text t = {0};
    if (!take(c, '"')) return t;
    t.p = c->p;
    while (c->p < c->end && *c->p != '"' && *c->p >= 0x20 && !c->bad) {
        unsigned ch = *c->p++;
        if (ch == '\\') {
            t.escaped = true;
            c->bad = !escape(c);
        } else if (ch >= 0x80) c->bad = !utf8_tail(c, ch);
    }
    t.len = (size_t)(c->p - t.p);
    if (c->p < c->end && *c->p == '"') ++c->p;
    else c->bad = true;
    return t;
}

static bool is(text t, const char *s) {
    return !t.escaped && t.len == strlen(s) && memcmp(t.p, s, t.len) == 0;
}
/* Iterate a container: true while another member follows. */
static bool more(cursor *c, uint32_t *n, int close) {
    if (peek(c) == close) {
        --c->depth;
        ++c->p;
        return false;
    }
    if (*n != 0 && !take(c, ',')) return false;
    ++*n;
    if (peek(c) < 0) c->bad = true;
    return !c->bad;
}

/* Next `"key":`; *id indexes names (count if unknown). Repeated or escaped keys are errors. */
static bool field(cursor *c, uint32_t *n, const char *const *names,
                  unsigned count, uint32_t *seen, unsigned *id) {
    if (!more(c, n, '}')) return false;
    text k = string(c);
    take(c, ':');
    for (*id = 0; *id < count && !is(k, names[*id]); ++*id) {}
    if (k.escaped || (*id < count && (*seen & (1u << *id)))) c->bad = true;
    if (*id < count) *seen |= 1u << *id;
    return !c->bad;
}

static bool match(cursor *c, int ch) {
    if (c->p == c->end || *c->p != ch) return false;
    ++c->p;
    return true;
}

static bool digits(cursor *c) {
    const uint8_t *start = c->p;
    while (c->p < c->end && *c->p >= '0' && *c->p <= '9') ++c->p;
    return c->p != start;
}

static bool literal(cursor *c, const char *word) {
    while (*word) if (!match(c, *word++)) return false;
    return true;
}

static bool scalar(cursor *c, int ch) {
    if (ch == 't') return literal(c, "true");
    if (ch == 'f') return literal(c, "false");
    if (ch == 'n') return literal(c, "null");
    match(c, '-');
    if (!match(c, '0') && !digits(c)) return false;
    if (match(c, '.') && !digits(c)) return false;
    if (!match(c, 'e') && !match(c, 'E')) return true;
    if (!match(c, '+')) match(c, '-');
    return digits(c);
}

static void skip(cursor *c) {
    int ch = peek(c);
    uint32_t n = 0;
    if (ch == '"') {
        (void)string(c);
    } else if (ch == '{' || ch == '[') {
        if (!take(c, ch)) return;
        while (more(c, &n, ch == '{' ? '}' : ']')) {
            if (ch == '{') (void)string(c), take(c, ':');
            skip(c);
        }
    } else if (!scalar(c, ch)) c->bad = true;
}

static uint32_t number(cursor *c) {
    uint64_t v = 0;
    (void)peek(c);
    const uint8_t *start = c->p;
    while (!c->bad && c->p < c->end && *c->p >= '0' && *c->p <= '9') {
        v = v * 10 + (uint64_t)(*c->p++ - '0');
        if (v > UINT32_MAX) c->bad = true;
    }
    size_t digits = (size_t)(c->p - start);
    if (digits == 0 || (digits > 1 && *start == '0') ||
        (c->p < c->end && *c->p && strchr(".eE", *c->p)))
        c->bad = true;
    return c->bad ? 0 : (uint32_t)v;
}

static uint32_t shape(text t) {
    static const char *const k[] = {"SCALAR", "VEC2", "VEC3", "VEC4"};
    for (uint32_t i = 0; i < 4; ++i) if (is(t, k[i])) return i + 1;
    return 0;
}
/* Read a flat object; returns the mask of names seen. kinds[i] stores names[i] in v[i]: n number,
 * r accessor reference, t type name, b boolean, v version "2.0", s ignored. */
static uint32_t record(cursor *c, const char *const *names, const char *kinds, uint32_t *v) {
    uint32_t n = 0, seen = 0;
    unsigned id, count = (unsigned)strlen(kinds);
    take(c, '{');
    while (field(c, &n, names, count, &seen, &id)) {
        char kind = id < count ? kinds[id] : 's';
        if (kind == 'n' || kind == 'r') v[id] = number(c);
        else if (kind == 't') v[id] = shape(string(c));
        else if (kind == 'v') c->bad |= !is(string(c), "2.0");
        else if (kind == 'b') {
            v[id] = peek(c) == 't';
            if (!literal(c, v[id] ? "true" : "false")) c->bad = true;
        } else skip(c);
        if (kind == 'r' && v[id] >= ZGLB_MAX_ACCESSORS) c->bad = true;
    }
    return seen;
}

static void parse_view(cursor *c, zglb_layout *l) {
    static const char *const k[] = {"buffer", "byteOffset", "byteLength", "byteStride"};
    uint32_t v[4] = {0}, seen = record(c, k, "nnnn", v);
    if ((seen & 5u) != 5u || v[0] != 0 || v[2] == 0 ||
        ((seen & 8u) && (v[3] < 4 || v[3] > 252 || v[3] % 4)) || l->view_count >= ZGLB_MAX_VIEWS)
        c->bad = true;
    else
        l->views[l->view_count++] = (zglb_view){v[1], v[2], v[3]};
}
static void parse_accessor(cursor *c, zglb_layout *l) {
    static const char *const k[] = {"bufferView", "byteOffset", "componentType",
                                    "count", "type", "normalized", "sparse"};
    uint32_t v[7] = {UINT32_MAX}, seen = record(c, k, "nnnntbs", v);
    if (seen & (1u << 6)) v[0] = UINT32_MAX; /* sparse: unreadable */
    if ((seen & 28u) != 28u || v[3] == 0 || l->accessor_count >= ZGLB_MAX_ACCESSORS)
        c->bad = true;
    else
        l->accessors[l->accessor_count++] = (zglb_accessor){
            v[0], v[1], v[3], v[2], (uint8_t)v[4], v[5] != 0};
}

static void parse_attributes(cursor *c, zglb_layout *l) {
    static const char *const k[] = {"POSITION", "NORMAL", "TEXCOORD_0", "JOINTS_0", "WEIGHTS_0"};
    int32_t *const slot[] = {&l->position, &l->normal, &l->texcoord, &l->joints, &l->weights};
    uint32_t v[5] = {0}, seen = record(c, k, "rrrrr", v);
    for (unsigned i = 0; i < 5 && !c->bad; ++i) if (seen & (1u << i)) *slot[i] = (int32_t)v[i];
}
static void parse_target(cursor *c, zglb_layout *l) {
    static const char *const k[] = {"POSITION"};
    uint32_t v[1] = {0};
    if (!record(c, k, "r", v) || l->target_count >= ZGLB_MAX_TARGETS)
        c->bad = true;
    else if (!c->bad) l->targets[l->target_count++] = (int32_t)v[0];
}
static void parse_primitive(cursor *c, zglb_layout *l) {
    static const char *const k[] = {"attributes", "indices", "mode", "targets"};
    uint32_t n = 0, seen = 0, t = 0;
    unsigned id;
    take(c, '{');
    while (field(c, &n, k, 4, &seen, &id)) {
        if (id == 0) parse_attributes(c, l);
        else if (id == 1) {
            uint32_t v = number(c);
            if (!(c->bad |= v >= ZGLB_MAX_ACCESSORS)) l->indices = (int32_t)v;
        } else if (id == 2) c->bad |= number(c) != 4;
        else if (id == 3 && take(c, '['))
            while (more(c, &t, ']')) parse_target(c, l);
        else skip(c);
    }
}

static void parse_mesh(cursor *c, zglb_layout *l) {
    static const char *const k[] = {"primitives"};
    uint32_t n = 0, seen = 0, p = 0;
    unsigned id;
    take(c, '{');
    while (field(c, &n, k, 1, &seen, &id)) {
        if (id != 0 || !take(c, '[')) skip(c);
        else while (more(c, &p, ']')) p == 1 ? parse_primitive(c, l) : skip(c);
    }
}

/* One view, accessor, mesh or buffer: n counts array members from 1. */
static void parse_element(cursor *c, unsigned id, uint32_t n, zglb_layout *l, uint32_t *bytes) {
    static const char *const k[] = {"byteLength", "uri"};
    uint32_t v[2] = {0};
    if (id == 1) parse_view(c, l);
    else if (id == 2) parse_accessor(c, l);
    else if (id == 3 && n == 1) parse_mesh(c, l);
    else if (id == 4) { /* exactly one buffer, embedded */
        c->bad |= n != 1 || record(c, k, "ns", v) != 1u;
        *bytes = v[0];
    } else skip(c);
}

static bool parse_document(const zglb_container *f, zglb_layout *l, uint32_t *bytes) {
    static const char *const k[] = {"asset", "bufferViews", "accessors",
                                    "meshes", "buffers", "extensionsRequired"};
    static const char *const version[] = {"version"};
    cursor c = {f->json, f->json + f->json_len, false, 0};
    uint32_t n = 0, seen = 0, v[1] = {0};
    unsigned id;
    take(&c, '{');
    while (field(&c, &n, k, 6, &seen, &id)) {
        uint32_t item = 0;
        if (id == 0) c.bad |= record(&c, version, "v", v) != 1u;
        else if (id == 5) c.bad = true;
        else if (id == 6) skip(&c);
        else if (take(&c, '[')) while (more(&c, &item, ']')) parse_element(&c, id, item, l, bytes);
    }
    return peek(&c) < 0 && !c.bad && c.p == c.end && (seen & 31u) == 31u;
}

enum role { VEC3, VEC2, INDEX, JOINT, WEIGHT };
typedef struct { const uint8_t *data; size_t stride, width; uint32_t count, type; } span;
static bool fits_role(const zglb_accessor *a, enum role r) {
    static const uint8_t components[] = {3, 2, 1, 4, 4};
    uint32_t t = a->component_type;
    bool small = t == U8 || t == U16;
    if (a->components != components[r]) return false;
    if (r == WEIGHT) return a->normalized ? small : t == F32;
    if (a->normalized) return false;
    if (r == INDEX) return t == U16 || t == U32;
    return r == JOINT ? small : t == F32;
}

/* The accessor, only if the layout indexes are sound and its type suits the role. */
static const zglb_accessor *usable(const zglb_layout *l, int32_t index, enum role r) {
    if (!l || index < 0 || (uint32_t)index >= l->accessor_count ||
        l->accessor_count > ZGLB_MAX_ACCESSORS || l->view_count > ZGLB_MAX_VIEWS)
        return NULL;
    const zglb_accessor *a = &l->accessors[index];
    return a->view < l->view_count && a->count && fits_role(a, r) ? a : NULL;
}

static bool valid_stride(size_t stride, size_t elem, enum role r) {
    return r != INDEX && stride >= elem && stride % 4 == 0 && stride <= 252;
}

static bool locate(const zglb_container *f, const zglb_layout *l,
                   int32_t index, enum role r, span *s) {
    const zglb_accessor *a = usable(l, index, r);
    if (!a || !f || !f->bin || f->bin_len > UINT32_MAX) return false;
    const zglb_view *v = &l->views[a->view];
    size_t width = a->component_type == U8 ? 1 : a->component_type == U16 ? 2 : 4;
    size_t elem = width * a->components;
    size_t stride = v->stride ? v->stride : elem;
    if (a->offset % width || (v->stride && !valid_stride(stride, elem, r))) return false;
    uint64_t need = a->offset + (uint64_t)(a->count - 1) * stride + elem;
    uint64_t start = (uint64_t)v->offset + a->offset;
    if ((uint64_t)v->offset + v->length > f->bin_len || need > v->length || start % width != 0)
        return false;
    *s = (span){f->bin + start, stride, width, a->count, a->component_type};
    return true;
}

static bool role_ok(const zglb_container *f, const zglb_layout *l, int32_t index, enum role r) {
    span s;
    return index == ZGLB_NONE || (locate(f, l, index, r, &s) && s.count == l->vertex_count);
}
static bool check_layout(const zglb_container *f, zglb_layout *l) {
    span s;
    if (!locate(f, l, l->position, VEC3, &s)) return false;
    l->vertex_count = s.count;
    if ((l->joints == ZGLB_NONE) != (l->weights == ZGLB_NONE)) return false;
    if (!role_ok(f, l, l->normal, VEC3) || !role_ok(f, l, l->texcoord, VEC2) ||
        !role_ok(f, l, l->joints, JOINT) || !role_ok(f, l, l->weights, WEIGHT))
        return false;
    for (uint32_t i = 0; i < l->target_count; ++i)
        if (!role_ok(f, l, l->targets[i], VEC3)) return false;
    if (l->indices == ZGLB_NONE) return l->vertex_count % 3 == 0;
    if (!locate(f, l, l->indices, INDEX, &s) || s.count % 3 != 0) return false;
    l->index_count = s.count;
    return true;
}

/* Other accessors can be read by index. Exclude padding from every view. */
static bool views_fit(const zglb_layout *l, uint32_t bytes) {
    for (uint32_t i = 0; i < l->view_count; ++i) {
        const zglb_view *v = &l->views[i];
        if ((uint64_t)v->offset + v->length > bytes) return false;
    }
    return true;
}

bool zglb_parse_mesh_layout(const zglb_container *file, zglb_layout *out) {
    if (!out) return false;
    memset(out, 0, sizeof(*out));
    if (!file || !file->json || !file->bin || file->json_len > UINT32_MAX ||
        file->json_len > PTRDIFF_MAX || file->bin_len > UINT32_MAX) return false;
    out->position = out->normal = out->texcoord = ZGLB_NONE;
    out->joints = out->weights = out->indices = ZGLB_NONE;
    uint32_t bytes = 0;
    if (parse_document(file, out, &bytes) && bytes <= file->bin_len && file->bin_len - bytes <= 3) {
        if (views_fit(out, bytes) && check_layout(file, out)) return true;
    }
    memset(out, 0, sizeof(*out));
    return false;
}

static bool finite_float(uint32_t bits, float *out) {
    if ((bits & 0x7f800000u) == 0x7f800000u) return false;
    memcpy(out, &bits, sizeof(bits));
    return true;
}

static size_t read_floats(const zglb_container *f, const zglb_layout *l,
                          int32_t index, enum role r, float *out, size_t cap) {
    size_t per = r == VEC2 ? 2 : 3;
    span s;
    if (!out || cap > SIZE_MAX / sizeof(*out) / per) return 0;
    bool ok = locate(f, l, index, r, &s) && s.count <= cap;
    for (size_t i = 0; ok && i < s.count * per; ++i) {
        uint32_t bits = le(s.data + i / per * s.stride + i % per * 4, 4);
        ok = finite_float(bits, &out[i]);
    }
    if (ok) return s.count;
    memset(out, 0, cap * per * sizeof(*out));
    return 0;
}

size_t zglb_read_vec3(const zglb_container *file, const zglb_layout *layout,
                      int32_t accessor, float *out, size_t cap) {
    return read_floats(file, layout, accessor, VEC3, out, cap);
}

size_t zglb_read_vec2(const zglb_container *file, const zglb_layout *layout,
                      int32_t accessor, float *out, size_t cap) {
    return read_floats(file, layout, accessor, VEC2, out, cap);
}

size_t zglb_read_indices(const zglb_container *file, const zglb_layout *layout,
                         uint32_t *out, size_t cap) {
    span s;
    if (!out || cap > SIZE_MAX / sizeof(*out)) return 0;
    bool ok = layout && locate(file, layout, layout->indices, INDEX, &s) &&
              s.count == layout->index_count && s.count % 3 == 0 && s.count <= cap;
    for (size_t i = 0; ok && i < s.count; ++i) {
        out[i] = le(s.data + i * s.stride, s.width);
        ok = out[i] < layout->vertex_count;
    }
    if (ok) return s.count;
    memset(out, 0, cap * sizeof(*out));
    return 0;
}

static bool weight_at(const span *s, const uint8_t *p, float *out) {
    uint32_t bits = le(p, s->width);
    if (s->type == F32) {
        if (!finite_float(bits, out)) return false;
    }
    else *out = (float)bits / (s->type == U8 ? 255.0f : 65535.0f);
    return *out >= 0.0f && *out <= 1.0f;
}
static bool read_vertex(const span *j, const span *w, size_t v, uint32_t limit,
                        uint16_t *joints, float *weights) {
    for (size_t k = 0; k < 4; ++k) {
        uint32_t joint = le(j->data + v * j->stride + k * j->width, j->width);
        if (joint >= limit) return false;
        joints[k] = (uint16_t)joint;
        if (!weight_at(w, w->data + v * w->stride + k * w->width, &weights[k]))
            return false;
    }
    return true;
}

size_t zglb_read_skin_weights_bounded(const zglb_container *file,
                                      const zglb_layout *layout, uint32_t joint_count,
                                      uint16_t *joints, float *weights, size_t cap) {
    span j, w;
    if (cap > SIZE_MAX / sizeof(*weights) / 4) return 0;
    bool ok = joints && weights && layout && locate(file, layout, layout->joints, JOINT, &j) &&
              locate(file, layout, layout->weights, WEIGHT, &w) &&
              j.count == layout->vertex_count && j.count == w.count && j.count <= cap;
    for (size_t v = 0; ok && v < j.count; ++v)
        ok = read_vertex(&j, &w, v, joint_count, joints + v * 4, weights + v * 4);
    if (ok) return j.count;
    if (joints) memset(joints, 0, cap * 4 * sizeof(*joints));
    if (weights) memset(weights, 0, cap * 4 * sizeof(*weights));
    return 0;
}

size_t zglb_read_skin_weights(const zglb_container *file,
                              const zglb_layout *layout, uint16_t *joints,
                              float *weights, size_t cap) {
    return zglb_read_skin_weights_bounded(file, layout, UINT32_MAX, joints, weights, cap);
}
