/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: LaunchAgent plist text for an optional contrib init output. */
#include "native_contrib_init_priv.h"

#include <stdio.h>

bool zcl_contrib_init_plist_text(const char *config, bool from_node,
                                 char *dst, size_t cap, size_t *n_out)
{
    const char *extra = from_node ? "    <string>--from_node=true</string>\n" : "";
    int n;
    if (!config || !dst || !n_out || cap == 0) return false;
    n = snprintf(dst, cap,
                 "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
                 "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" "
                 "\"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n"
                 "<plist version=\"1.0\">\n"
                 "<dict>\n"
                 "  <key>Label</key>\n"
                 "  <string>com.z23.contrib.autopilot</string>\n"
                 "  <key>ProgramArguments</key>\n"
                 "  <array>\n"
                 "    <string>z23</string>\n"
                 "    <string>contrib</string>\n"
                 "    <string>autopilot</string>\n"
                 "    <string>--config=%s</string>\n"
                 "%s"
                 "  </array>\n"
                 "  <key>StartInterval</key>\n"
                 "  <integer>300</integer>\n"
                 "  <key>RunAtLoad</key>\n"
                 "  <true/>\n"
                 "  <key>LowPriorityIO</key>\n"
                 "  <true/>\n"
                 "  <key>Nice</key>\n"
                 "  <integer>15</integer>\n"
                 "</dict>\n"
                 "</plist>\n",
                 config, extra);
    if (n <= 0 || (size_t)n >= cap) return false;
    *n_out = (size_t)n;
    return true;
}
