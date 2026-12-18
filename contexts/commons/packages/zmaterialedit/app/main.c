/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
/* purpose: Demonstrate a staged material edit and print its viewport digest. */
#include "zmaterialedit/zmaterialedit.h"
#include <inttypes.h>
#include <stdio.h>

static bool stage_checker(zme_session *session)
{
    const zme_node checker = { .kind = ZME_SCALAR, .even = {1, 0, 0},
                               .odd = {0.6, 0, 0}, .cells = 4 };
    unsigned node;
    return zme_add_node(session, &checker, &node) == ZME_OK &&
           zme_connect(session, node, ZME_MATERIAL, ZME_ROUGHNESS) == ZME_OK &&
           zme_connect(session, ZME_MATERIAL, node, ZME_ROUGHNESS) == ZME_CYCLE;
}

static bool stage_finish(zme_session *session)
{
    const float drags[] = {0.71f, 0.70f, 0.69f};
    for (size_t i = 0; i < sizeof drags / sizeof *drags; ++i)
        if (zme_stage_scalar(session, ZME_ROUGHNESS, drags[i]) != ZME_OK)
            return false;
    return zme_stage_color(session, ZME_ALBEDO, ZRC_SRGB,
                           (zrc_vec3){0.55, 0.35, 0.20}) == ZME_OK &&
           zme_stage_color(session, ZME_EMISSIVE, ZRC_REC709,
                           (zrc_vec3){0.12, 0.06, 0.03}) == ZME_OK;
}

int main(void)
{
    zme_session session;
    if (zme_init_preset(&session, ZMAT_PRESET_STEEL) != ZME_OK ||
        zme_stage_preset(&session, ZMAT_PRESET_WOOD) != ZME_OK ||
        zme_commit(&session) != ZME_OK) {
        fputs("Could not initialize the steel and wood presets\n", stderr);
        return 1;
    }
    if (!stage_checker(&session) || !stage_finish(&session) ||
        zme_commit(&session) != ZME_OK) {
        fputs("Could not complete the material edit\n", stderr);
        return 1;
    }
    const uint64_t edited = zme_viewport(&session)->digest;
    if (zme_undo(&session) != ZME_OK || zme_redo(&session) != ZME_OK ||
        zme_viewport(&session)->digest != edited) {
        fputs("Undo and redo could not restore the edited viewport\n", stderr);
        return 1;
    }
    printf("%016" PRIx64 "\n", edited);
    return 0;
}
