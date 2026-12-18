/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "znetsess/znetsess.h"

#include <inttypes.h>
#include <stdio.h>

static int session_selftest(void)
{
    struct znetsess_lease leases[2];
    struct znetsess_snapshot snapshots[4];
    struct znetsess_entity entities[8];
    struct znetsess_input_frame inputs[8];
    struct znetsess_session session;
    struct znetsess_entity initial = {.id = 7, .region_id = 3};
    struct znetsess_input input = {.move_x = 2, .flags = 9};
    struct znetsess_entity authoritative;
    const struct znetsess_config config = {
        .local_owner_id = 11, .interp_delay = 1,
        .epsilon = 0.0, .max_rollback_ticks = 4
    };
    const struct znetsess_storage storage = {
        leases, 2, snapshots, 4, entities, 2, inputs, 8
    };
    uint64_t digest;
    if (!znetsess_session_init(&session, &config, &storage) ||
        !znetsess_session_begin(&session, 99, 0, &initial) ||
        !znetsess_session_step(&session, 1, 1, &input) ||
        !znetsess_step(&initial, &input, &authoritative) ||
        !znetsess_session_reconcile(&session, 1, 1, &authoritative, 0) ||
        !znetsess_session_digest(&session, &digest))
        return 1;
    printf("znetsess selftest ok %016" PRIx64 "\n", digest);
    return 0;
}

int main(void)
{
    return session_selftest();
}
