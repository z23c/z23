/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: Borrow the validated Windows parent while its path pin stays live. */
#ifndef ZCL_PLATFORM_DIRECTORY_PATH_PIN_INTERNAL_H
#define ZCL_PLATFORM_DIRECTORY_PATH_PIN_INTERNAL_H

#include "platform/directory_transaction.h"

#if defined(_WIN32)
struct platform_directory_transaction platform_directory_path_pin_borrow_parent(
    const struct platform_directory_path_pin *pin);
#endif
#endif
