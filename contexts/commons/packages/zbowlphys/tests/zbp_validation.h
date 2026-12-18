/* SPDX-License-Identifier: Apache-2.0 */
static void invalid_step(struct zbp_world *w, double dt)
{
    unsigned char before[sizeof(*w)];
    memcpy(before, w, sizeof(*w));
    struct zbp_event event = {.impulse_ns=42};
    unsigned char event_before[sizeof(event)];
    memcpy(event_before, &event, sizeof(event));
    size_t count = 77;
    assert(zbp_world_step(w, dt, &event, 1, &count) != ZCONTRACT_OK);
    assert(memcmp(before, w, sizeof(*w)) == 0 && count == 77);
    assert(memcmp(event_before, &event, sizeof(event)) == 0);
}

static void invalid_release(struct zbp_world *w)
{
    struct zbp_ball_spec bad;
    assert(zbp_ball_spec_default(&bad) == ZCONTRACT_OK);
    struct zbp_release r = {.start_board=15,.speed_mps=8};
    unsigned char expected[sizeof(*w)];
    memcpy(expected, w, sizeof(*w));
    assert(zbp_ball_release(w, NULL, &r) != ZCONTRACT_OK);
    assert(zbp_ball_release(w, &bad, NULL) != ZCONTRACT_OK);
    assert(zbp_ball_release(w, &w->ball.spec, &r) != ZCONTRACT_OK);
    bad.mass_kg = 8;
    assert(zbp_ball_release(w, &bad, &r) != ZCONTRACT_OK);
    assert(zbp_ball_spec_default(&bad) == ZCONTRACT_OK);
    bad.radius_m = 0.12;
    assert(zbp_ball_release(w, &bad, &r) != ZCONTRACT_OK);
    assert(zbp_ball_spec_default(&bad) == ZCONTRACT_OK);
    r.rev_rpm = INFINITY;
    assert(zbp_ball_release(w, &bad, &r) != ZCONTRACT_OK);
    r.rev_rpm = NAN;
    assert(zbp_ball_release(w, &bad, &r) != ZCONTRACT_OK);
    assert(memcmp(expected,w,sizeof(*w)) == 0);
}

static void validation(void)
{
    struct zbp_world w;
    assert(zbp_world_init(&w, ZBP_OIL_DRY) == ZCONTRACT_OK);
    invalid_release(&w);
    invalid_step(&w,NAN);
    invalid_step(&w,INFINITY);
    invalid_step(&w,0.051);
    invalid_step(&w,0);
    size_t count = 42;
    unsigned char expected[sizeof(w)];
    memcpy(expected,&w,sizeof(w));
    union { size_t count; struct zbp_event event; } overlap = {.count=99};
    assert(zbp_world_step(NULL,0.01,NULL,0,&count) != ZCONTRACT_OK);
    assert(zbp_world_step(&w,0.01,NULL,1,&count) != ZCONTRACT_OK);
    assert(zbp_world_step(&w,0.01,NULL,0,NULL) != ZCONTRACT_OK);
    assert(zbp_world_step(&w,0.01,(struct zbp_event *)&w,1,&count) != ZCONTRACT_OK);
    assert(zbp_world_step(&w,0.01,&overlap.event,1,&overlap.count) != ZCONTRACT_OK);
    assert(memcmp(expected,&w,sizeof(w)) == 0 && count == 42 && overlap.count == 99);
    w.oil.film_um[10][10] = NAN;
    invalid_step(&w,0.01);
    assert(zbp_world_init(&w,ZBP_OIL_DRY) == ZCONTRACT_OK);
    struct zbp_ball_spec spec;
    assert(zbp_ball_spec_default(&spec) == ZCONTRACT_OK);
    struct zbp_release r = {.start_board=20,.speed_mps=8};
    assert(zbp_ball_release(&w,&spec,&r) == ZCONTRACT_OK);
    w.ball.body.pos.z = -9999.9;
    w.ball.body.vel.z = -400;
    w.pins[0].pit = true;
    invalid_step(&w,0.01);
}

static void rack_and_time(void)
{
    struct zbp_world a, b;
    assert(zbp_world_init(&a, ZBP_OIL_SPORT_FLAT_42FT) == ZCONTRACT_OK);
    assert(zbp_world_init(&b, ZBP_OIL_SPORT_FLAT_42FT) == ZCONTRACT_OK);
    assert(a.pins[0].body.pos.x == 0 && a.pins[0].body.pos.z == ZBP_HEADPIN_Z_M);
    unsigned adjacent = 0;
    for (unsigned i = 0; i < ZBP_PIN_COUNT; ++i) {
        struct zcontract_vec3d pa = a.pins[i].body.pos;
        assert(pa.y == ZBP_PIN_COM_Y_M);
        for (unsigned j = i + 1; j < ZBP_PIN_COUNT; ++j) {
            struct zcontract_vec3d pb = a.pins[j].body.pos;
            double d = hypot(pa.x - pb.x, pa.z - pb.z);
            assert(d >= ZBP_FOOT_M - 1e-12);
            if (fabs(d-ZBP_FOOT_M) < 1e-12) ++adjacent;
        }
    }
    assert(adjacent == 18 && zbp_world_standing(&a) == 10 && zbp_world_settled(&a));
    b.ball.body.vel.z = -0.0;
    assert(zbp_world_digest(&a) == zbp_world_digest(&b));
    struct zbp_ball_spec spec;
    assert(zbp_ball_spec_default(&spec) == ZCONTRACT_OK);
    struct zbp_release r = {.start_board=16,.loft_height_m=0.15,.speed_mps=8,.rev_rpm=250};
    assert(zbp_ball_release(&a,&spec,&r) == ZCONTRACT_OK);
    assert(zbp_ball_release(&b,&spec,&r) == ZCONTRACT_OK);
    size_t count;
    assert(zbp_world_step(&a,0.05,NULL,0,&count) == ZCONTRACT_OK);
    for (unsigned i = 0; i < 48; ++i)
        assert(zbp_world_step(&b,ZBP_SUBSTEP_S/2,NULL,0,&count) == ZCONTRACT_OK);
    assert(a.ticks == 24 && b.ticks == 24 && zbp_world_digest(&a) == zbp_world_digest(&b));
}
