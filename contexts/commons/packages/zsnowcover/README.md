# zsnowcover

A caller-owned C23 snowpack and surface shading library. Each surface carries
one zero-initialized `zsc_state`. Use `zsc_defaults()` for a 52° repose angle
and full cover at 4 cm of snow.

- Call `zsc_step` with the current weather conditions, local wind, temperature,
  incident solar irradiance, geometric normal, shelter, and elapsed seconds.
  Vectors are in world space with +Y up. Snowfall is liquid water equivalent
  in mm/h, wind is in m/s, temperature is in °C, and irradiance is in W/m².
- Accumulation tapers with slope, decreases on windward aspects, and
  increases on leeward aspects. Fully sheltered, downward-facing, and
  repose-angle-or-steeper surfaces receive zero new snow. Existing snow at
  any site remains available for melt.
- The local pack mixes fresh powder with existing snow by mass and volume.
  Sensible heat and absorbed sunlight compact and darken the pack and melt
  snow. `runoff_mmps` is the meltwater delivered during a step divided by the
  step duration. Use it as the liquid input to a surface wetness model.
  The model assumes immediate drainage and computes wind deposition locally.
- Call `zsc_modulate` with a linear-space PBR material and geometric and
  detailed normals. It returns a material and unit normal blended by
  coverage. Stable grain seeds vary dielectric reflectance for subtle
  glints within the existing specular response.
- All storage belongs to the caller. Error returns preserve the state and
  output arguments.

The example prints the road, roof, cliff, and awning results after ten minutes
of heavy snow followed by ten minutes of thaw. The tests also check liquid
mass balance, wind direction, material bounds, and transactional validation.
