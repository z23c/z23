/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
/* Included from test_zplaybench.c after the fixture helpers. */
static void test_run_input_aliases(void)
{
    struct fixture f;
    prepare(&f, SAME);
    struct world world = {0};
    struct zpb_run out;
    /* Place each input inside the writable range at a nonzero offset. */
    union {
        struct zpb_frame frames[TICKS];
        uint64_t scratch[2 * TICKS];
        struct zpb_run report;
        struct {
            uint64_t pad;
            struct zpb_scenario scenario;
            struct zpb_profile profile;
            struct zpb_storage storage;
        } inputs;
    } u;
    u.inputs.scenario = f.scenario;
    u.inputs.profile = f.profile;
    u.inputs.storage = f.storage;
    assert(!zplaybench_run(&u.inputs.scenario, &f.profile, &f.storage,
                           &world, step, &u.report));
    assert(!zplaybench_run(&f.scenario, &u.inputs.profile, &f.storage,
                           &world, step, &u.report));
    assert(!zplaybench_run(&f.scenario, &f.profile, &u.inputs.storage,
                           &world, step, &u.report));

    f.storage.frames = u.frames;
    u.inputs.storage = f.storage;
    assert(!zplaybench_run(&u.inputs.scenario, &f.profile, &f.storage,
                           &world, step, &out));
    assert(!zplaybench_run(&f.scenario, &u.inputs.profile, &f.storage,
                           &world, step, &out));
    assert(!zplaybench_run(&f.scenario, &f.profile, &u.inputs.storage,
                           &world, step, &out));

    f.storage.frames = f.frames;
    f.storage.scratch = u.scratch;
    u.inputs.storage = f.storage;
    assert(!zplaybench_run(&u.inputs.scenario, &f.profile, &f.storage,
                           &world, step, &out));
    assert(!zplaybench_run(&f.scenario, &u.inputs.profile, &f.storage,
                           &world, step, &out));
    assert(!zplaybench_run(&f.scenario, &f.profile, &u.inputs.storage,
                           &world, step, &out));
    assert(world.state == 0);
}
