/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#ifndef OPENWORLD_WEATHER_H
#define OPENWORLD_WEATHER_H

#include <stdbool.h>
#include <stdint.h>
#include <zweatherlight/zweatherlight.h>

enum ow_weather_preset {
    OW_WEATHER_CLEAR,
    OW_WEATHER_OVERCAST,
    OW_WEATHER_RAIN,
    OW_WEATHER_STORM,
    OW_WEATHER_SNOW,
    OW_WEATHER_PRESET_COUNT
};

struct ow_weather_rig {
    zwl_env env;
    enum ow_weather_preset preset;
    zwl_point point;
    zwl_surface road;
    zwl_surface ground;
};

bool ow_weather_init(struct ow_weather_rig *rig, enum ow_weather_preset preset);
bool ow_weather_step(struct ow_weather_rig *rig, float dt,
                     float player_x, float player_y, float player_z);
bool ow_weather_set_preset(struct ow_weather_rig *rig, enum ow_weather_preset preset);
uint64_t ow_weather_digest(const struct ow_weather_rig *rig);
void ow_weather_sky_rgb(const struct ow_weather_rig *rig, uint8_t rgb[3]);
void ow_weather_ground_rgb(const struct ow_weather_rig *rig, uint8_t rgb[3]);
void ow_weather_road_rgb(const struct ow_weather_rig *rig, uint8_t rgb[3]);
void ow_weather_sun_rgb(const struct ow_weather_rig *rig, uint8_t rgb[3]);
const char *ow_weather_preset_name(enum ow_weather_preset preset);
bool ow_weather_preset_parse(const char *name, enum ow_weather_preset *preset);

#endif
