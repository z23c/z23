/* SPDX-License-Identifier: Apache-2.0 */
#ifndef ZGS_INTERNAL_H
#define ZGS_INTERNAL_H
#include "zgamestarter/zgamestarter.h"

struct zgs_file { const char *path, *text; };
extern const char *const zgs_games[4];
enum zgs_status zgs_write(const char *dir, const struct zgs_file files[5],
                          struct zgs_scaffold_result *out);
#endif
