/* SPDX-License-Identifier: Apache-2.0 */
#ifndef ZGAMESTARTER_H
#define ZGAMESTARTER_H
#include <stddef.h>
#include <stdbool.h>

enum zgs_template_id {
    ZGS_TMPL_3D_SANDBOX, ZGS_TMPL_ARCADE_PHYSICS,
    ZGS_TMPL_VEHICLE_FLIGHT, ZGS_TMPL_P2P_ROOM
};

enum zgs_status { ZGS_OK, ZGS_INVALID, ZGS_UNSAFE_DEST, ZGS_IO_ERROR };

struct zgs_template_info {
    enum zgs_template_id id;
    const char *slug, *category, *description;
    size_t file_count;
};

struct zgs_scaffold_result {
    size_t files_written, bytes_written;
};

/* Metadata strings have static lifetime. */
size_t zgs_template_count(void);
bool zgs_template_get(size_t index, struct zgs_template_info *out);
bool zgs_template_find(const char *slug, struct zgs_template_info *out);
bool zgs_validate_project_name(const char *name);

/* Use an absent or empty directory under an existing parent.
 * On I/O failure, out counts completed files. Inspect partial output before retrying. */
enum zgs_status zgs_scaffold_project(const char *dest_dir, const char *project_name,
                                    enum zgs_template_id tmpl, struct zgs_scaffold_result *out);
#endif
