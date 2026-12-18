/* SPDX-License-Identifier: Apache-2.0 */
static void test_camera(void)
{
    zrender_camera cam;
    zrender_frustum fr;
    float eye[3] = { 0.f, 0.f, 5.f };
    float center[3] = { 0.f, 0.f, 0.f };
    float up[3] = { 0.f, 1.f, 0.f };
    float zero[3] = { 0.f, 0.f, 0.f };
    float bad_up[3] = { 0.f, 0.f, 1.f };
    float origin[3] = { 0.f, 0.f, 0.f };
    float behind[3] = { 0.f, 0.f, 8.f };
    float lateral[3] = { 40.f, 0.f, 0.f };
    float farp[3] = { 0.f, 0.f, -40.f };
    float bmin[3] = { -0.2f, -0.2f, -0.2f };
    float bmax[3] = { 0.2f, 0.2f, 0.2f };
    float omin[3] = { 39.f, -0.2f, -0.2f };
    float omax[3] = { 41.f, 0.2f, 0.2f };
    memset(&cam, 0, sizeof cam);
    expect(zrender_camera_perspective(&cam, 1.04719755f, 1.f, 0.1f, 20.f, eye, center, up),
           "perspective");
    expect(nearf(cam.view[14], -5.f), "look-at depth");
    expect(cam.proj[0] > 0.f && cam.proj[5] > 0.f, "perspective scale");
    expect(zrender_frustum_from_vp(&fr, cam.view_proj), "frustum");
    expect(zrender_frustum_test_sphere(&fr, origin, 0.4f) != ZRENDER_CULL_OUT, "in front");
    expect(zrender_frustum_test_aabb(&fr, bmin, bmax) != ZRENDER_CULL_OUT, "aabb in");
    expect(zrender_frustum_test_sphere(&fr, behind, 0.3f) == ZRENDER_CULL_OUT, "behind");
    expect(zrender_frustum_test_sphere(&fr, lateral, 0.3f) == ZRENDER_CULL_OUT, "outside");
    expect(zrender_frustum_test_aabb(&fr, omin, omax) == ZRENDER_CULL_OUT, "aabb outside");
    expect(zrender_frustum_test_sphere(&fr, farp, 0.3f) == ZRENDER_CULL_OUT, "far");
    expect(!zrender_camera_perspective(&cam, 0.f, 1.f, 0.1f, 20.f, eye, center, up), "fov");
    expect(!zrender_camera_perspective(&cam, 1.f, 1.f, 2.f, 2.f, eye, center, up), "near");
    expect(!zrender_camera_perspective(&cam, 1.f, 0.f, 0.1f, 20.f, eye, center, up), "aspect");
    expect(!zrender_camera_perspective(&cam, 1.f, 1.f, 0.1f, 20.f, eye, center, zero), "up");
    expect(!zrender_camera_perspective(&cam, 1.f, 1.f, 0.1f, 20.f, eye, center, bad_up), "parallel");
    expect(!zrender_camera_perspective(&cam, nanf(""), 1.f, 0.1f, 20.f, eye, center, up), "nan fov");
    expect(nearf(cam.view[14], -5.f), "unchanged");
    expect(zrender_camera_ortho(&cam, -2.f, 2.f, -1.f, 1.f, 0.1f, 20.f, eye, center, up), "ortho");
    expect(!zrender_camera_ortho(&cam, 1.f, 1.f, -1.f, 1.f, 0.1f, 20.f, eye, center, up), "ortho deg");
}

static int plane_near(const zrender_plane *a, const zrender_plane *b)
{
    float da = a->d - b->d;
    unsigned i;
    if (da < 0.f)
        da = -da;
    if (da > 0.002f)
        return 0;
    for (i = 0; i < 3u; i++) {
        float d = a->n[i] - b->n[i];
        if (d < 0.f)
            d = -d;
        if (d > 0.002f)
            return 0;
    }
    return 1;
}

static void test_camera_guards(void)
{
    zrender_camera cam, scaled_cam;
    zrender_frustum fr, fr_lo, fr_hi;
    float eye[3] = { 0.f, 0.f, 5.f };
    float center[3] = { 0.f, 0.f, 0.f };
    float up[3] = { 0.f, 1.f, 0.f };
    float big_up[3] = { 1e20f, 1e20f, 0.f };
    float origin[3] = { 0.f, 0.f, 0.f };
    float behind[3] = { 0.f, 0.f, 8.f };
    float vp_lo[16], vp_hi[16];
    unsigned i;
    memset(&cam, 0, sizeof cam);
    cam.view[14] = -5.f;
    expect(!zrender_camera_perspective(&cam, 1.f, 1e-40f, 0.1f, 20.f, eye, center, up), "tiny aspect");
    expect(nearf(cam.view[14], -5.f), "aspect untouched");
    expect(!zrender_camera_perspective(&cam, 1.f, 1.f, 2e38f, 3e38f, eye, center, up), "depth overflow");
    expect(nearf(cam.view[14], -5.f), "depth untouched");
    expect(zrender_camera_perspective(&cam, 1.04719755f, 1.f, 0.1f, 20.f, eye, center, up), "base cam");
    expect(zrender_camera_perspective(&scaled_cam, 1.04719755f, 1.f, 0.1f, 20.f, eye, center, big_up),
           "huge up");
    for (i = 0; i < 16u; i++)
        expect(isfinite(scaled_cam.view_proj[i]), "huge up finite");
    expect(zrender_frustum_from_vp(&fr, cam.view_proj), "base fr");
    for (i = 0; i < 16u; i++) {
        vp_lo[i] = cam.view_proj[i] * 1e-11f;
        vp_hi[i] = cam.view_proj[i] * 1e20f;
    }
    expect(zrender_frustum_from_vp(&fr_lo, vp_lo), "scale 1e-11");
    expect(zrender_frustum_from_vp(&fr_hi, vp_hi), "scale 1e20");
    for (i = 0; i < 6u; i++) {
        expect(plane_near(&fr.planes[i], &fr_lo.planes[i]), "plane 1e-11");
        expect(plane_near(&fr.planes[i], &fr_hi.planes[i]), "plane 1e20");
    }
    expect(zrender_frustum_test_sphere(&fr_lo, origin, 0.4f) != ZRENDER_CULL_OUT, "scaled in");
    expect(zrender_frustum_test_sphere(&fr_hi, behind, 0.3f) == ZRENDER_CULL_OUT, "scaled out");
    expect(zrender_camera_ortho(&cam, -FLT_MAX, FLT_MAX, -1.f, 1.f, 0.1f, 20.f, eye, center, up),
           "wide ortho");
    for (i = 0; i < 16u; i++)
        expect(isfinite(cam.view_proj[i]), "wide ortho finite");
    {
        float far_eye[3] = { 0.f, 0.f, 16777216.f };
        cam.view[14] = -5.f;
        expect(!zrender_camera_perspective(&cam, 1.04719755f, 1.f, 0.1f, FLT_MAX, far_eye, center, up),
               "singular far eye");
        expect(nearf(cam.view[14], -5.f), "singular untouched");
    }
}

static void test_depth_extremes(void)
{
    expect(zrender_depth_key(FLT_MAX, -FLT_MAX, FLT_MAX, 0) == 16777215u, "far depth");
    expect(zrender_depth_key(-FLT_MAX, -FLT_MAX, FLT_MAX, 0) == 0u, "near depth");
    expect(zrender_depth_key(FLT_MAX, -FLT_MAX, FLT_MAX, 1) == 0u, "far transparent");
}

static void fill_cmd(zrender_draw_cmd *cmd, uint32_t layer, uint32_t mesh)
{
    memset(cmd, 0, sizeof *cmd);
    cmd->mesh_id = mesh;
    cmd->material_id = 1u;
    cmd->instance_count = 1u;
    cmd->index_count = 3u;
    cmd->sort_key = zrender_make_sort_key(layer, 1u, 1u, 0u);
}

static void test_queue_guards(void)
{
    zrender_draw_cmd cmds[4];
    zrender_draw_cmd scratch[4];
    zrender_queue q;
    zrender_batch_ratio ratio;
    fill_cmd(&cmds[0], 0u, 1u);
    cmds[0].instance_offset = 0u;
    fill_cmd(&cmds[1], 1u, 1u);
    cmds[1].instance_offset = 1u;
    expect(zrender_queue_init(&q, cmds, 4), "q init");
    expect(zrender_queue_push(&q, &cmds[0]), "push 0");
    expect(!zrender_queue_sort(&q, cmds), "one overlap");
    expect(zrender_queue_sort(&q, scratch), "one disjoint");
    fill_cmd(&cmds[1], 0u, 2u);
    expect(zrender_queue_push(&q, &cmds[1]), "push 1");
    expect(!zrender_queue_sort(&q, cmds), "overlap reject");
    expect(!zrender_queue_sort(&q, cmds + 1), "partial overlap");
    expect(q.cmds[0].mesh_id == 1u && q.cmds[1].mesh_id == 2u, "unsorted");
    expect(zrender_queue_sort(&q, scratch), "disjoint sort");
    q.count = 0u;
    fill_cmd(&cmds[0], 0u, 4u);
    cmds[0].instance_offset = 0u;
    fill_cmd(&cmds[1], 1u, 4u);
    cmds[1].instance_offset = 1u;
    expect(zrender_queue_push(&q, &cmds[0]) && zrender_queue_push(&q, &cmds[1]), "layer push");
    expect(zrender_queue_sort(&q, scratch), "layer sort");
    expect(zrender_queue_batch(&q, &ratio), "layer batch");
    expect(ratio.before == 2u && ratio.after == 2u, "layers stay split");
}

static int px_rgba(const uint8_t *p, uint32_t x, uint32_t y, uint32_t w, uint8_t r, uint8_t g,
                   uint8_t b, uint8_t a)
{
    const uint8_t *c = p + ((size_t)y * w + x) * 4u;
    return c[0] == r && c[1] == g && c[2] == b && c[3] == a;
}

static void test_raster_pixels(void)
{
    uint8_t pix[8 * 8 * 4];
    zrender_fb fb = { pix, 8, 8 };
    uint32_t i;
    expect(zrender_raster_clear(&fb, 0, 0, 0, 255), "pix clear");
    expect(zrender_raster_triangle_2d(&fb, 1, 1, 5, 1, 1, 5, 255, 0, 0, 255), "cover tri");
    expect(px_rgba(pix, 2, 2, 8, 255, 0, 0, 255), "inside pixel");
    expect(px_rgba(pix, 1, 1, 8, 255, 0, 0, 255), "vertex pixel");
    expect(px_rgba(pix, 6, 6, 8, 0, 0, 0, 255), "outside pixel");
    for (i = 0; i < sizeof pix; i++)
        pix[i] = 0x5a;
    expect(!zrender_raster_triangle_2d(&fb, INT32_MIN, INT32_MIN, INT32_MAX, INT32_MIN, INT32_MIN,
                                       INT32_MAX, 9, 9, 9, 9),
           "extreme rejected");
    expect(pix[0] == 0x5a && pix[sizeof pix - 1u] == 0x5a, "extreme untouched");
    expect(zrender_raster_triangle_2d(&fb, -(1 << 28), -(1 << 28), 1 << 28, -(1 << 28), 0, 1 << 28, 1,
                                      2, 3, 4),
           "limit coords");
}
