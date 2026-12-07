/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: Windows Task Scheduler task XML for a contrib init output. */
#include "native_contrib_init_priv.h"

#include <stdio.h>

bool zcl_contrib_init_wintask_text(const char *config, bool from_node,
                                   char *dst, size_t cap, size_t *n_out)
{
    const char *extra = from_node ? " --from_node=true" : "";
    int n;
    if (!config || !dst || !n_out || cap == 0) return false;
    /* Pure 7-bit ASCII, Task Scheduler v1.2 schema. The config path is a
     * validated single token (no <, >, &, quote, or control byte), so it is
     * safe as XML text and as one command argument. */
    n = snprintf(dst, cap,
                 "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
                 "<Task version=\"1.2\" "
                 "xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\">\n"
                 "  <RegistrationInfo>\n"
                 "    <Description>Z23 Volunteer Compute Autopilot</Description>\n"
                 "  </RegistrationInfo>\n"
                 "  <Triggers>\n"
                 "    <LogonTrigger>\n"
                 "      <Enabled>true</Enabled>\n"
                 "      <Repetition>\n"
                 "        <Interval>PT5M</Interval>\n"
                 "        <StopAtDurationEnd>false</StopAtDurationEnd>\n"
                 "      </Repetition>\n"
                 "    </LogonTrigger>\n"
                 "  </Triggers>\n"
                 "  <Settings>\n"
                 "    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>\n"
                 "    <DisallowStartIfOnBatteries>true</DisallowStartIfOnBatteries>\n"
                 "    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>\n"
                 "    <Priority>7</Priority>\n"
                 "  </Settings>\n"
                 "  <Actions Context=\"Author\">\n"
                 "    <Exec>\n"
                 "      <Command>z23.exe</Command>\n"
                 "      <Arguments>contrib autopilot --config=%s%s</Arguments>\n"
                 "    </Exec>\n"
                 "  </Actions>\n"
                 "</Task>\n",
                 config, extra);
    if (n <= 0 || (size_t)n >= cap) return false;
    *n_out = (size_t)n;
    return true;
}
