/* SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"
#include <stdio.h>
#include <string.h>

static const struct zgs_template_info catalog[] = {
    {ZGS_TMPL_3D_SANDBOX, "3d-sandbox", "movement",
     "60 Hz character with jumping, world limits and an orbit camera", 5},
    {ZGS_TMPL_ARCADE_PHYSICS, "arcade-physics", "physics",
     "Elastic sphere collisions, gravity and scoring in a box", 5},
    {ZGS_TMPL_VEHICLE_FLIGHT, "vehicle-flight", "vehicles",
     "Ground drive, hover and six-axis flight with a live HUD", 5},
    {ZGS_TMPL_P2P_ROOM, "p2p-room", "multiplayer",
     "Local peer simulation with input snapshots and replay after correction", 5}
};

size_t zgs_template_count(void)
{
    return sizeof catalog / sizeof catalog[0];
}

bool zgs_template_get(size_t index, struct zgs_template_info *out)
{
    if (!out || index >= zgs_template_count()) return false;
    *out = catalog[index];
    return true;
}

bool zgs_template_find(const char *slug, struct zgs_template_info *out)
{
    if (!slug) return false;
    for (size_t i = 0; i < zgs_template_count(); ++i)
        if (strcmp(slug, catalog[i].slug) == 0) return zgs_template_get(i, out);
    return false;
}

bool zgs_validate_project_name(const char *name)
{
    if (!name || !*name) return false;
    for (size_t i = 0; name[i]; ++i) {
        if (i == 48) return false;
        if (name[i] >= 'a' && name[i] <= 'z') continue;
        if (name[i] >= '0' && name[i] <= '9') continue;
        if (!i || (name[i] != '-' && name[i] != '_')) return false;
    }
    return true;
}

static const char license[] =
    "SPDX-License-Identifier: Apache-2.0\n"
    "\n"
    "Licensed under the Apache License, Version 2.0 (the \"License\").\n"
    "You may obtain a copy at https://www.apache.org/licenses/LICENSE-2.0\n"
    "\n"
    "Unless required by applicable law or agreed to in writing, software\n"
    "distributed under the License is distributed on an \"AS IS\" BASIS,\n"
    "WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.\n"
    "See the License for the specific language governing permissions and\n"
    "limitations under the License.\n";

static const char makefile[] =
    "CC ?= cc\n"
    "CFLAGS ?= -std=c23 -O2 -Wall -Wextra -Werror -pedantic\n"
    "ifeq ($(OS),Windows_NT)\n"
    "EXE = .exe\n"
    "endif\n"
    ".PHONY: run test clean\n"
    "game$(EXE): src/main.c\n"
    "\t$(CC) $(CFLAGS) $< -o $@ -lm\n"
    "run: game$(EXE)\n"
    "\t./$<\n"
    "test: game$(EXE)\n"
    "\t./$< --selftest\n"
    "clean:\n"
    "\t$(RM) game$(EXE)\n";

static const char assets[] =
    "{\n"
    "  \"hash\": \"sha3-256\",\n"
    "  \"examples\": {\n"
    "    \"scene.glb\": \"z23://asset/0000000000000000000000000000000000000000000000000000000000000000\",\n"
    "    \"jump.wav\": \"z23://asset/1111111111111111111111111111111111111111111111111111111111111111\"\n"
    "  }\n"
    "}\n";

enum zgs_status zgs_scaffold_project(const char *dir, const char *name,
                                    enum zgs_template_id id, struct zgs_scaffold_result *out)
{
    if (!out) return ZGS_INVALID;
    *out = (struct zgs_scaffold_result){0};
    struct zgs_template_info info;
    if (!dir || !*dir || !zgs_validate_project_name(name) || !zgs_template_get(id, &info))
        return ZGS_INVALID;

    char guide[1024];
    int n = snprintf(guide, sizeof guide,
        "# %s\n\n%s (%s).\n\n"
        "With a C23 compiler and make, run `make test`, then `make run`.\n"
        "Try `./game --ticks=10` for ten JSON frames. Use `make clean` to reset.\n\n"
        "In `src/main.c`, replace the scripted input in `step` with controls.\n"
        "Each tick advances 1/60 second of simulated time. No clock or display required.\n"
        "Keep binary assets outside version control. Replace the example digests in\n"
        "`assets.json` with the SHA3-256 of each file before resolving its URI.\n",
        name, info.description, info.slug);
    if (n < 0 || (size_t)n >= sizeof guide) return ZGS_IO_ERROR;
    const struct zgs_file files[] = {
        {"src/main.c", zgs_games[id]}, {"Makefile", makefile}, {"assets.json", assets},
        {"README.md", guide}, {"LICENSE", license}
    };
    return zgs_write(dir, files, out);
}
