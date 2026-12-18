/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zattachment/zattachment.h"

#include <math.h>
#include <stdio.h>

int main(void)
{
    zatt_host hosts[3];
    zatt_socket sockets[2];
    zatt_binding_slot bindings[2];
    zatt_registry reg;
    if (zatt_registry_init(&reg, hosts, 3, sockets, 2, bindings, 2) != ZATT_OK)
        return 1;
    zatt_host_id car, driver, light;
    zatt_pose identity = zatt_pose_identity();
    if (zatt_host_add(&reg, "car", ZATT_CATEGORY_VEHICLE, 1200, identity, &car) ||
        zatt_host_add(&reg, "driver", ZATT_CATEGORY_CHARACTER, 80, identity, &driver) ||
        zatt_host_add(&reg, "light", ZATT_CATEGORY_TOOL, 2.5, identity, &light))
        return 1;
    zatt_socket_id seat, hand;
    if (zatt_socket_add(&reg, car, "seat", ZATT_VEHICLE_SEAT, identity,
                        ZATT_CATEGORY_CHARACTER, 200, true, &seat) ||
        zatt_socket_add(&reg, driver, "hand-r", ZATT_HAND_R,
                        identity, ZATT_CATEGORY_TOOL, 10, true, &hand))
        return 1;
    zatt_binding binding;
    if (zatt_attach(&reg, seat, driver, identity, &binding) ||
        zatt_attach(&reg, hand, light, identity, &binding))
        return 1;
    const double c = 0.70710678118654752440;
    zatt_pose moved = {{10, 20, 30}, {c, 0, 0, c}, 1};
    zatt_pose world;
    double mass;
    if (zatt_host_set_pose(&reg, car, moved) ||
        zatt_eval_world(&reg, light, &world) || zatt_subtree_mass(&reg, car, &mass))
        return 1;
    if (!isfinite(world.position.x) ||
        printf("{\"ok\":true,\"light_position\":[%.17g,%.17g,%.17g],"
               "\"attached_mass_kg\":%.17g}\n", world.position.x,
               world.position.y, world.position.z, mass) < 0)
        return 1;
    return 0;
}
