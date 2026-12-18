/* SPDX-License-Identifier: Apache-2.0 */
static int normal_len(const zmesh_vertex *v)
{
    float s = v->nx * v->nx + v->ny * v->ny + v->nz * v->nz;
    return near(sqrtf(s), 1.f);
}

static void test_box(void)
{
    zmesh_vertex verts[24];
    uint32_t idx[36];
    uint32_t nv = 0;
    uint32_t ni = 0;
    zanim_vec3 lo;
    zanim_vec3 hi;
    uint32_t i;
    zmesh_vertex sentinel;
    uint32_t one = 7;
    memset(&sentinel, 0x5a, sizeof sentinel);
    verts[0] = sentinel;
    expect(zmesh_gen_box(2.f, 2.f, 2.f, verts, 23, idx, 36, &nv, &ni) != 0,
           "box short verts");
    expect(verts[0].px == sentinel.px, "box short untouched");
    expect(zmesh_gen_box(2.f, 4.f, 6.f, verts, 24, idx, 35, &nv, &ni) != 0,
           "box short idx");
    expect(zmesh_gen_box(2.f, 4.f, 6.f, verts, 24, idx, 36, &nv, &ni) == 0,
           "box rc");
    expect(nv == 24u && ni == 36u, "box counts");
    for (i = 0; i < nv; i++)
        expect(normal_len(&verts[i]), "box normal");
    expect(zmesh_compute_aabb(verts, nv, &lo, &hi) == 0, "box aabb rc");
    expect(vec_near(lo, -1.f, -2.f, -3.f), "box min");
    expect(vec_near(hi, 1.f, 2.f, 3.f), "box max");
    for (i = 0; i < nv; i++) {
        verts[i].nx = 0.f;
        verts[i].ny = 0.f;
        verts[i].nz = 0.f;
    }
    expect(zmesh_recompute_normals(verts, nv, idx, ni) == 0, "box renorm");
    for (i = 0; i < nv; i++)
        expect(normal_len(&verts[i]), "box renorm unit");
    expect(zmesh_recompute_normals(verts, nv, idx, 2) != 0, "bad index count");
    for (i = 0; i < nv; i++) {
        verts[i].nx = 0.25f;
        verts[i].ny = 0.25f;
        verts[i].nz = 0.25f;
    }
    expect(zmesh_recompute_normals(verts, nv, idx, 0) != 0, "zero index count");
    expect(near(verts[0].nx, 0.25f) && near(verts[0].ny, 0.25f) &&
               near(verts[0].nz, 0.25f),
           "zero index count untouched");
    idx[0] = 99;
    expect(zmesh_recompute_normals(verts, nv, idx, ni) != 0, "bad index");
    expect(near(verts[0].nx, 0.25f), "bad index untouched");
    (void)one;
}

static void test_sphere_grid(void)
{
    zmesh_vertex verts[64];
    uint32_t idx[128];
    uint32_t nv = 0;
    uint32_t ni = 0;
    uint32_t i;
    zanim_vec3 lo;
    zanim_vec3 hi;
    expect(zmesh_gen_uv_sphere(2.f, 2, 4, verts, 64, idx, 128, &nv, &ni) == 0,
           "sphere rc");
    expect(nv == 15u && ni == 48u, "sphere counts");
    for (i = 0; i < nv; i++)
        expect(normal_len(&verts[i]), "sphere normal");
    expect(zmesh_compute_aabb(verts, nv, &lo, &hi) == 0, "sphere aabb");
    expect(near(lo.y, -2.f) && near(hi.y, 2.f), "sphere y");
    expect(near(lo.x, -2.f) && near(hi.x, 2.f), "sphere x");
    {
        uint32_t t;
        int outward = 0;
        for (t = 0; t + 2u < ni; t += 3u) {
            const zmesh_vertex *a = &verts[idx[t]];
            const zmesh_vertex *b = &verts[idx[t + 1u]];
            const zmesh_vertex *c = &verts[idx[t + 2u]];
            double ux = (double)b->px - (double)a->px;
            double uy = (double)b->py - (double)a->py;
            double uz = (double)b->pz - (double)a->pz;
            double vx = (double)c->px - (double)a->px;
            double vy = (double)c->py - (double)a->py;
            double vz = (double)c->pz - (double)a->pz;
            double nx = uy * vz - uz * vy;
            double ny = uz * vx - ux * vz;
            double nz = ux * vy - uy * vx;
            double face = hypot(nx, hypot(ny, nz));
            double dot = nx * (double)a->nx + ny * (double)a->ny + nz * (double)a->nz;
            if (face > 1e-12) {
                outward++;
                expect(dot > 0.0, "sphere face outward");
            }
        }
        expect(outward > 0, "sphere has outward faces");
    }
    expect(zmesh_gen_uv_sphere(1.f, 1u, 4u, verts, 64, idx, 128, &nv, &ni) != 0,
           "sphere stacks");
    expect(zmesh_gen_uv_sphere(1.f, 100000u, 100000u, verts, 64, idx, 128,
                               &nv, &ni) != 0,
           "sphere overflow");
    expect(zmesh_gen_uv_sphere(1.f, 2, 4, verts, 14, idx, 128, &nv, &ni) != 0,
           "sphere short");
    expect(zmesh_gen_grid(2.f, 4.f, 2, 3, verts, 64, idx, 128, &nv, &ni) == 0,
           "grid rc");
    expect(nv == 12u && ni == 36u, "grid counts");
    for (i = 0; i < nv; i++)
        expect(near(verts[i].ny, 1.f) && near(verts[i].nx, 0.f), "grid normal");
    expect(zmesh_compute_aabb(verts, nv, &lo, &hi) == 0, "grid aabb");
    expect(vec_near(lo, -1.f, 0.f, -2.f), "grid min");
    expect(vec_near(hi, 1.f, 0.f, 2.f), "grid max");
    expect(zmesh_gen_grid(2.f, 4.f, 2, 3, verts, 11, idx, 128, &nv, &ni) != 0,
           "grid short");
    expect(zmesh_compute_aabb(verts, 0, &lo, &hi) != 0, "empty aabb");
}

static zmaterial solid(void)
{
    zmaterial m;
    memset(&m, 0, sizeof m);
    m.base_color[0] = 1.f;
    m.base_color[1] = 0.f;
    m.base_color[2] = 0.5f;
    m.base_color[3] = 1.f;
    m.metallic = 0.f;
    m.roughness = 1.f;
    m.alpha_mode = ZMATERIAL_ALPHA_OPAQUE;
    m.double_sided = 0;
    return m;
}

static void test_material(void)
{
    zmaterial m = solid();
    char buf[256];
    char tiny[8];
    const char *want =
        "{\"base_color\":[1,0,0.5,1],\"metallic\":0,\"roughness\":1,"
        "\"emissive\":[0,0,0],\"alpha_mode\":0,\"double_sided\":false}";
    float nan = nanf("");
    expect(zmaterial_validate(&m) == 0, "mat ok");
    expect(zmaterial_to_json(&m, buf, sizeof buf) == 0, "json rc");
    expect(strcmp(buf, want) == 0, "json text");
    expect(strchr(buf, '.') != NULL, "json decimal point");
    m.metallic = 1.40129846e-45f;
    expect(zmaterial_to_json(&m, buf, sizeof buf) == 0, "json subnormal rc");
    expect(strstr(buf, "1.4013e-45") != NULL, "json flt true min");
    m.metallic = 0.f;
    {
        size_t need = strlen(want);
        char exact[160];
        char almost[160];
        char zero_cap = 0x5a;
        memset(exact, 0x5a, sizeof exact);
        expect(zmaterial_to_json(&m, exact, need + 1u) == 0, "json exact rc");
        expect(strcmp(exact, want) == 0, "json exact text");
        memset(almost, 0x5a, sizeof almost);
        expect(zmaterial_to_json(&m, almost, need) != 0, "json one short rc");
        expect(almost[0] == 0, "json one short cleared");
        expect(zmaterial_to_json(&m, &zero_cap, 0) != 0, "json zero cap rc");
        expect(zero_cap == 0x5a, "json zero cap untouched");
    }
    memset(tiny, 0x5a, sizeof tiny);
    expect(zmaterial_to_json(&m, tiny, sizeof tiny) != 0, "json short rc");
    expect(tiny[0] == 0, "json short cleared");
    m.metallic = nan;
    expect(zmaterial_validate(&m) != 0, "nan metallic");
    memset(buf, 0x5a, sizeof buf);
    expect(zmaterial_to_json(&m, buf, sizeof buf) != 0, "json nan rc");
    expect(buf[0] == 0, "json nan cleared");
    m = solid();
    m.roughness = 1.1f;
    expect(zmaterial_validate(&m) != 0, "roughness high");
    m = solid();
    m.metallic = -0.01f;
    expect(zmaterial_validate(&m) != 0, "metallic low");
    m = solid();
    m.alpha_mode = 3;
    expect(zmaterial_validate(&m) != 0, "alpha mode");
    m = solid();
    m.double_sided = 2;
    expect(zmaterial_validate(&m) != 0, "double sided");
    m = solid();
    m.emissive[1] = 2.f;
    expect(zmaterial_validate(&m) != 0, "emissive high");
}
