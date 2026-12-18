/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * Private loader transaction and test interfaces. */
#ifndef ZCL_HOTSWAP_LOADER_INTERNAL_H
#define ZCL_HOTSWAP_LOADER_INTERNAL_H

#include "hotswap/hotswap.h"

struct hotswap_leaf_tx {
    struct zcl_hotswap_leaf_replacement staged[ZCL_HOTSWAP_GEN_MAX_REPLACED];
    char names[ZCL_HOTSWAP_GEN_MAX_REPLACED][sizeof(((struct hotswap_load_report *)0)->replaced[0])];
    size_t staged_count;
    bool stage_failed;
    char stage_error[256];
};

#ifdef ZCL_TESTING
bool hotswap_test_stage(struct hotswap_leaf_tx *tx, const char *path,
                        zcl_command_handler_fn handler);
void hotswap_test_snapshot(struct hotswap_load_report *report,
                           const struct zcl_hotswap_manifest_v2 *manifest);
#ifndef _WIN32
#include "hotswap/hotswap_service.h"
bool hotswap_test_publish_fd(int fd,
    const struct zcl_hotswap_service_contract *contract,
    const struct zcl_hotswap_service_candidate *candidate,
    struct zcl_hotswap_service_report *report);
#endif
#endif
#endif
