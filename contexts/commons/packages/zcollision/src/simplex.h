/* SPDX-License-Identifier: Apache-2.0 */
struct zcol_md {
    struct zcol_vec3 w;
    struct zcol_vec3 pa;
    struct zcol_vec3 pb;
};

struct zcol_simplex {
    struct zcol_md v[4];
    int n;
};

struct zcol_md zcol_md_support(const struct zcol_hull* a, const struct zcol_hull* b, struct zcol_vec3 dir);
int zcol_gjk_run(const struct zcol_hull* a, const struct zcol_hull* b, struct zcol_simplex* s);
