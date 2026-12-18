/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "zcsg/zcsg.h"
#include <float.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

typedef zcsg_vec V;
typedef zcsg_triangle Tri;
typedef zcsg_mesh Mesh;
typedef zcsg_polygon Poly;
typedef zcsg_node Node;
static const double eps = 1e-9;
static V add(V a, V b) { return (V){a.x + b.x, a.y + b.y, a.z + b.z}; }
static V sub(V a, V b) { return (V){a.x - b.x, a.y - b.y, a.z - b.z}; }
static V mul(V a, double k) { return (V){a.x * k, a.y * k, a.z * k}; }
static double dot(V a, V b) { return a.x * b.x + a.y * b.y + a.z * b.z; }
static V cross(V a, V b) {
  return (V){a.y * b.z - a.z * b.y, a.z * b.x - a.x * b.z,
             a.x * b.y - a.y * b.x};
}
static double norm(V a) { return sqrt(dot(a, a)); }
static V normal(const V *v) { return cross(sub(v[1], v[0]), sub(v[2], v[0])); }
static V unit(V a) { return mul(a, 1 / norm(a)); }
static bool near(V a, V b) { return norm(sub(a, b)) <= eps; }
static bool valid(V v) {
  return fabs(v.x) <= 1e30 && fabs(v.y) <= 1e30 && fabs(v.z) <= 1e30;
}
static bool ready(Mesh *m) {
  if (!m)
    return false;
  m->count = 0;
  return m->tri && m->capacity <= SIZE_MAX / sizeof(Tri);
}
static bool clear(Mesh *m) {
  if (m && m->tri && m->capacity <= SIZE_MAX / sizeof(Tri))
    memset(m->tri, 0, m->capacity * sizeof(Tri));
  if (m)
    m->count = 0;
  return false;
}
static bool emit(Mesh *m, V a, V b, V c) {
  if (m->count >= m->capacity)
    return false;
  m->tri[m->count++] = (Tri){{a, b, c}};
  return true;
}
static bool edge(const Mesh *m, V a, V b) {
  size_t same = 0, reverse = 0;
  if (near(a, b))
    return false;
  for (size_t i = 0; i < m->count; i++) {
    const V *v = m->tri[i].v;
    for (int j = 0; j < 3; j++) {
      V p = v[j], q = v[(j + 1) % 3];
      same += near(a, p) && near(b, q);
      reverse += near(a, q) && near(b, p);
    }
  }
  return same == 1 && reverse == 1;
}
static bool geometry(const Mesh *m) {
  if (!m || !m->tri || !m->count || m->count > m->capacity ||
      m->capacity > SIZE_MAX / sizeof(Tri))
    return false;
  for (size_t i = 0; i < m->count; i++) {
    const V *v = m->tri[i].v;
    for (int j = 0; j < 3; j++)
      if (!valid(v[j]))
        return false;
    if (norm(normal(v)) <= eps * eps)
      return false;
  }
  return true;
}
bool zcsg_validate_manifold(const Mesh *m) {
  if (!geometry(m))
    return false;
  double vol = 0;
  for (size_t i = 0; i < m->count; i++) {
    const V *v = m->tri[i].v;
    for (int j = 0; j < 3; j++)
      if (!edge(m, v[j], v[(j + 1) % 3]))
        return false;
    vol += dot(sub(v[0], m->tri[0].v[0]), normal(v));
  }
  return vol > 0;
}
bool zcsg_make_box(double x, double y, double z, double a, double b, double c,
                   Mesh *m) {
  if (!ready(m) || m->capacity < 12 || !valid((V){x, y, z}) ||
      !valid((V){a, b, c}) || !(a > eps && b > eps && c > eps))
    return clear(m);
  V v[8];
  for (int i = 0; i < 8; i++)
    v[i] = (V){x + (i & 1 ? a : -a) / 2, y + (i & 2 ? b : -b) / 2,
               z + (i & 4 ? c : -c) / 2};
  static const int faces[][4] = {{0, 2, 3, 1}, {4, 5, 7, 6}, {0, 1, 5, 4},
                                 {2, 6, 7, 3}, {0, 4, 6, 2}, {1, 3, 7, 5}};
  for (int i = 0; i < 6; i++) {
    const int *f = faces[i];
    emit(m, v[f[0]], v[f[1]], v[f[2]]);
    emit(m, v[f[0]], v[f[2]], v[f[3]]);
  }
  return zcsg_validate_manifold(m) || clear(m);
}
static V rim(size_t i, size_t n, double r, double z) {
  double t = 6.283185307179586 * (double)(i % n) / (double)n;
  return (V){r * cos(t), r * sin(t), z};
}
bool zcsg_make_prism(double r, double h, size_t n, Mesh *m) {
  if (!ready(m) || n < 3 || n - 1 > m->capacity / 4 || !valid((V){r, h, 0}) ||
      r <= eps || h <= eps)
    return clear(m);
  for (size_t i = 0; i < n; i++) {
    V a = rim(i, n, r, -h / 2), b = rim(i + 1, n, r, -h / 2), c = b, d = a;
    c.z = d.z = h / 2;
    emit(m, a, b, c);
    emit(m, a, c, d);
    if (i && i + 1 < n) {
      emit(m, rim(0, n, r, -h / 2), b, a);
      emit(m, rim(0, n, r, h / 2), d, c);
    }
  }
  return zcsg_validate_manifold(m) || clear(m);
}
static void rotate(double *a, double *b, double t) {
  double x = *a;
  *a = x * cos(t) - *b * sin(t);
  *b = x * sin(t) + *b * cos(t);
}
bool zcsg_transform(Mesh *m, double x, double y, double z, double a, double b,
                    double c) {
  if (!geometry(m) || !valid((V){x, y, z}) || !valid((V){a, b, c}))
    return clear(m);
  for (size_t i = 0; i < m->count; i++)
    for (int j = 0; j < 3; j++) {
      V *p = &m->tri[i].v[j];
      rotate(&p->y, &p->z, x);
      rotate(&p->z, &p->x, y);
      rotate(&p->x, &p->y, z);
      *p = add(*p, (V){a, b, c});
    }
  return geometry(m) || clear(m);
}

// Integrate in a local frame to avoid cancellation for translated solids.
static void integrate(const V *v, V ref, zcsg_mass *p, double *q) {
  V a = sub(v[0], ref), b = sub(v[1], ref), c = sub(v[2], ref);
  double d = dot(a, cross(b, c)) / 6;
  double u[][3] = {{a.x, a.y, a.z}, {b.x, b.y, b.z}, {c.x, c.y, c.z}};
  V s = add(add(a, b), c);
  double sum[] = {s.x, s.y, s.z};
  p->volume_m3 += d;
  p->area_m2 += norm(normal(v)) / 2;
  for (int i = 0; i < 3; i++) {
    p->centroid[i] += d * sum[i] / 4;
    for (int j = i; j < 3; j++) {
      double t = sum[i] * sum[j];
      for (int k = 0; k < 3; k++)
        t += u[k][i] * u[k][j];
      q[3 * i + j] += d * t / 20;
    }
  }
}
bool zcsg_mass_properties(const Mesh *m, double rho, zcsg_mass *p) {
  if (!p)
    return false;
  *p = (zcsg_mass){0};
  if (!(rho > 0 && rho <= 1e30) || !zcsg_validate_manifold(m))
    return false;
  V ref = m->tri[0].v[0];
  double q[9] = {0}, offset[] = {ref.x, ref.y, ref.z};
  for (size_t k = 0; k < m->count; k++)
    integrate(m->tri[k].v, ref, p, q);
  if (p->volume_m3 < 1e-90) {
    *p = (zcsg_mass){0};
    return false;
  }
  p->mass_kg = rho * p->volume_m3;
  for (int i = 0; i < 3; i++)
    p->centroid[i] /= p->volume_m3;
  for (int i = 0; i < 3; i++) {
    if (fabs(p->centroid[i]) > 3e30) {
      *p = (zcsg_mass){0};
      return false;
    }
  }
  for (int i = 0; i < 3; i++)
    for (int j = i; j < 3; j++) {
      q[3 * i + j] =
          rho * (q[3 * i + j] - p->volume_m3 * p->centroid[i] * p->centroid[j]);
    }
  for (int i = 0; i < 3; i++) {
    p->centroid[i] += offset[i];
    for (int j = i; j < 3; j++) {
      double t =
          i == j ? q[4 * ((i + 1) % 3)] + q[4 * ((i + 2) % 3)] : -q[3 * i + j];
      p->inertia_kg_m2[3 * i + j] = p->inertia_kg_m2[3 * j + i] = t;
    }
  }
  return true;
}

// Node zero is the missing child. Back leaves are solid, front leaves empty.
// Accepted faces grow from the bottom of the arena, pending fragments from the
// top.
typedef struct {
  zcsg_workspace w;
  size_t used, kept, top;
  bool building, operand_b, inside, reverse, subtract;
  V dir, origin;
} Tree;
static bool push(Tree *t, Poly p, size_t node) {
  if (t->top == t->kept)
    return false;
  p.node = node;
  t->w.polys[--t->top] = p;
  return true;
}
static bool branch(Tree *t, Node *n, int front, Poly p) {
  if (p.count < 3)
    return false;
  if (n->child[front])
    return push(t, p, n->child[front]);
  if (t->building) {
    if (t->used >= t->w.node_cap)
      return false;
    t->w.nodes[t->used] = (Node){t->dir, t->origin, {0}};
    n->child[front] = ++t->used;
    return true;
  }
  if (front == t->inside)
    return true;
  // B must survive both perturbations of its plane. A owns coincident faces.
  if (t->operand_b && !p.second) {
    p.second = true;
    return push(t, p, 1);
  }
  if (t->kept == t->top)
    return false;
  if (t->reverse)
    for (size_t i = 0; i < p.count / 2; i++) {
      size_t j = p.count - 1 - i;
      V tmp = p.v[i];
      p.v[i] = p.v[j];
      p.v[j] = tmp;
    }
  t->w.polys[t->kept++] = p;
  return true;
}
static bool append(Poly *p, V v) {
  if (p->count >= 64)
    return false;
  p->v[p->count++] = v;
  return true;
}
static bool split(Tree *t, Node *n, const Poly *p, const double *d) {
  Poly half[2] = {0};
  half[0].second = half[1].second = p->second;
  for (size_t i = 0; i < p->count; i++) {
    size_t j = (i + 1) % p->count;
    if (d[i] <= eps && !append(&half[0], p->v[i]))
      return false;
    if (d[i] >= -eps && !append(&half[1], p->v[i]))
      return false;
    if (fabs(d[i]) > eps && fabs(d[j]) > eps && d[i] * d[j] < 0) {
      V v = add(p->v[i], mul(sub(p->v[j], p->v[i]), d[i] / (d[i] - d[j])));
      if (!append(&half[0], v) || !append(&half[1], v))
        return false;
    }
  }
  return branch(t, n, 0, half[0]) && branch(t, n, 1, half[1]);
}
static bool visit(Tree *t, Poly p) {
  Node *n = &t->w.nodes[p.node - 1];
  double d[64];
  bool front = false, back = false;
  for (size_t i = 0; i < p.count; i++) {
    d[i] = dot(n->normal, sub(p.v[i], n->origin));
    front |= d[i] > eps;
    back |= d[i] < -eps;
  }
  if (front && back)
    return split(t, n, &p, d);
  if (!front && !back) {
    if (t->building)
      return true;
    front = (dot(n->normal, t->dir) > 0) !=
            ((t->inside || (!t->operand_b && t->subtract)) != p.second);
  }
  return branch(t, n, front, p);
}
static bool traverse(Tree *t, const Mesh *m, bool build) {
  t->building = build;
  for (size_t i = 0; i < m->count; i++) {
    const V *v = m->tri[i].v;
    t->dir = unit(normal(v));
    t->origin = v[0];
    if (!t->used) {
      if (!t->w.node_cap)
        return false;
      t->w.nodes[t->used++] = (Node){t->dir, t->origin, {0}};
      continue;
    }
    if (!push(t, (Poly){{v[0], v[1], v[2]}, 3, 0, false}, 1))
      return false;
    while (t->top < t->w.poly_cap) {
      Poly p = t->w.polys[t->top++];
      if (!visit(t, p))
        return false;
    }
  }
  return true;
}

// Subdivide each edge at every incident patch vertex before triangulating.
// This also resolves T junctions across independently clipped coplanar faces.
static bool insert_point(Poly *p, size_t base, V a, V dir, double length, V v) {
  double u = dot(sub(v, a), dir);
  if (u <= eps || u >= length - eps || !near(add(a, mul(dir, u)), v))
    return true;
  size_t i = base;
  while (i < p->count && dot(sub(p->v[i], a), dir) < u)
    i++;
  if (i < p->count && near(p->v[i], v))
    return true;
  if (i > base && near(p->v[i - 1], v))
    return true;
  if (p->count >= 64)
    return false;
  for (size_t j = p->count; j > i; j--)
    p->v[j] = p->v[j - 1];
  p->v[i] = v;
  p->count++;
  return true;
}
static bool stitch(const Tree *t, Poly *p, V a, V b) {
  double length = norm(sub(b, a));
  if (length <= eps || !append(p, a))
    return false;
  V dir = unit(sub(b, a));
  size_t base = p->count;
  for (size_t i = 0; i < t->kept; i++) {
    const Poly *q = &t->w.polys[i];
    for (size_t j = 0; j < q->count; j++)
      if (!insert_point(p, base, a, dir, length, q->v[j]))
        return false;
  }
  return true;
}
static bool triangulate(const Tree *t, const Poly *q, Mesh *out) {
  Poly p = {0};
  V center = {0};
  for (size_t i = 0; i < q->count; i++) {
    center = add(center, q->v[i]);
    if (!stitch(t, &p, q->v[i], q->v[(i + 1) % q->count]))
      return false;
  }
  if (p.count == 3)
    return emit(out, p.v[0], p.v[1], p.v[2]);
  center = mul(center, 1.0 / q->count);
  for (size_t i = 0; i < p.count; i++)
    if (!emit(out, center, p.v[i], p.v[(i + 1) % p.count]))
      return false;
  return true;
}
static bool clip(Tree *t, const Mesh *solid, const Mesh *faces, bool inside,
                 bool b, bool reverse) {
  t->used = 0;
  t->inside = inside;
  t->operand_b = b;
  t->reverse = reverse;
  return traverse(t, solid, true) && traverse(t, faces, false);
}
static bool workspace(const zcsg_workspace *w) {
  return w && w->nodes && w->polys && w->node_cap <= SIZE_MAX / sizeof(Node) &&
         w->poly_cap <= SIZE_MAX / sizeof(Poly);
}
bool zcsg_boolean(zcsg_op op, const Mesh *a, const Mesh *b, zcsg_workspace *w,
                  Mesh *out) {
  if (!ready(out) || !workspace(w) || (unsigned)op > ZCSG_OP_SUBTRACT ||
      !zcsg_validate_manifold(a) || !zcsg_validate_manifold(b))
    return clear(out);
  Tree t = {.subtract = op == ZCSG_OP_SUBTRACT, .w = *w, .top = w->poly_cap};
  if (!clip(&t, b, a, op == ZCSG_OP_INTERSECT, false, false) ||
      !clip(&t, a, b, op != ZCSG_OP_UNION, true, op == ZCSG_OP_SUBTRACT))
    return clear(out);
  for (size_t i = 0; i < t.kept; i++)
    if (!triangulate(&t, &w->polys[i], out))
      return clear(out);
  return !out->count || zcsg_validate_manifold(out) || clear(out);
}

static void put32(unsigned char *p, uint32_t u) {
  for (int i = 0; i < 4; i++)
    p[i] = (unsigned char)(u >> (8 * i));
}
static void put_float(unsigned char *p, double d) {
  static_assert(sizeof(float) == 4 && FLT_RADIX == 2 && FLT_MANT_DIG == 24 &&
                FLT_MAX_EXP == 128);
  float f = (float)d;
  uint32_t u;
  memcpy(&u, &f, sizeof u);
  put32(p, u);
}
static void put_vec(unsigned char *p, V v) {
  put_float(p, v.x);
  put_float(p + 4, v.y);
  put_float(p + 8, v.z);
}
static bool label(const char *s) {
  if (!s || !*s)
    return false;
  for (size_t i = 0; s[i]; i++)
    if (i >= 80 || s[i] < ' ' || s[i] > '~')
      return false;
  return true;
}
static bool output(void *buf, size_t cap, size_t *len) {
  if (len)
    *len = 0;
  if (buf)
    memset(buf, 0, cap);
  return buf && len;
}
bool zcsg_export_stl_binary(const Mesh *m, const char *tag, unsigned char *buf,
                            size_t cap, size_t *len) {
  if (!output(buf, cap, len) || !label(tag) || cap < 84 || !m ||
      m->count > UINT32_MAX || m->count > (cap - 84) / 50 ||
      !zcsg_validate_manifold(m))
    return false;
  memcpy(buf, tag, strlen(tag));
  put32(buf + 80, (uint32_t)m->count);
  for (size_t i = 0; i < m->count; i++) {
    const V *v = m->tri[i].v;
    unsigned char *p = buf + 84 + i * 50;
    put_vec(p, unit(normal(v)));
    for (int j = 0; j < 3; j++)
      put_vec(p + 12 + 12 * j, v[j]);
  }
  *len = 84 + 50 * m->count;
  return true;
}
typedef struct {
  char *buf;
  size_t cap, n;
} Text;
static bool write_text(Text *t, const char *s) {
  size_t n = strlen(s);
  if (n >= t->cap - t->n)
    return false;
  memcpy(t->buf + t->n, s, n + 1);
  t->n += n;
  return true;
}
// Scientific notation has exactly one leading digit. Skip the entire locale
// separator, including multibyte encodings, without changing process state.
static bool number(Text *t, double d) {
  char s[96];
  int n = snprintf(s, sizeof s, "%.16e", d);
  if (n < 0 || (size_t)n >= sizeof s)
    return false;
  char *point = s + 1 + (s[0] == '-');
  char *exp = strrchr(s, 'e');
  if (!exp || exp - point < 17)
    return false;
  *point = '.';
  memmove(point + 1, exp - 16, strlen(exp - 16) + 1);
  return write_text(t, s);
}
static bool line(Text *t, const char *prefix, V v) {
  return write_text(t, prefix) && number(t, v.x) && write_text(t, " ") &&
         number(t, v.y) && write_text(t, " ") && number(t, v.z) &&
         write_text(t, "\n");
}
static bool solid_name(Text *t, const char *name, double tol) {
  return write_text(t, name) && write_text(t, " // tolerance_mm ") &&
         number(t, tol) && write_text(t, "\n");
}
static bool ascii(Text *t, const Mesh *m, const char *name, double tol) {
  if (!write_text(t, "solid ") || !solid_name(t, name, tol))
    return false;
  for (size_t i = 0; i < m->count; i++) {
    const V *v = m->tri[i].v;
    if (!line(t, "  facet normal ", unit(normal(v))) ||
        !write_text(t, "    outer loop\n"))
      return false;
    for (int j = 0; j < 3; j++)
      if (!line(t, "      vertex ", v[j]))
        return false;
    if (!write_text(t, "    endloop\n  endfacet\n"))
      return false;
  }
  return write_text(t, "endsolid ") && solid_name(t, name, tol);
}
bool zcsg_export_stl_ascii(const Mesh *m, const char *name, double tol,
                           char *buf, size_t cap, size_t *len) {
  if (!output(buf, cap, len) || !label(name) || !isfinite(tol) || tol < 0 ||
      !zcsg_validate_manifold(m))
    return false;
  Text t = {buf, cap, 0};
  if (!ascii(&t, m, name, tol)) {
    memset(buf, 0, cap);
    return false;
  }
  *len = t.n;
  return true;
}
