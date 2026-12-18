/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#ifndef OPENWORLD_SCENE_H
#define OPENWORLD_SCENE_H

#include <raylib.h>
#include "sky_combat/gpu_runtime.h"
#include "sky_combat/openworld_tv.h"
#include "sky_combat/openworld_weather.h"

void ow_scene_neighborhood(const struct ow_weather_rig *weather);
void ow_scene_house(const struct ow_world *world);
void ow_scene_screen(Texture2D texture);
void ow_scene_man(const struct ow_world *world);
void ow_scene_shadows_and_sky(const struct ow_world *world,
                              const struct ow_weather_rig *weather,
                              enum sky_gpu_quality_tier tier);
void ow_scene_precipitation(const struct ow_world *world,
                            const struct ow_weather_rig *weather);
void ow_scene_fog(const struct ow_world *world, const struct ow_weather_rig *weather);

#endif
