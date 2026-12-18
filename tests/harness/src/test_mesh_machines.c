/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: Registered ops.mesh.machines owner-key observation acceptance. */

#include "test/test_core.h"

int mesh_status_owner_machines_case(void);

int test_mesh_machines(void)
{
    int failures = mesh_status_owner_machines_case();
    printf("=== mesh_machines: %d failures ===\n", failures);
    return failures;
}
