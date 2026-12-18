# zmunicipal

Caller-owned municipal winter operations, dispatch mission controller, priority
route planner, road-clearing percentage tracker, equipment loadout manager,
checksummed binary persistence, and winter vehicle audio mixer bridge in pure
ISO C23.

## Features

- **Equipment Loadout**: blade types (`STRAIGHT`, `V_PLOW`, `WING`, `UNDERBODY`)
  with physical swath width, push efficiency, scrape factor, and hydraulic load,
  paired with configurable salt spreader rate (kg/lane-km), hopper tracking, and
  brine pre-wet option.
- **Road Segments & Clearing Tracker**: caller-owned municipal street network
  (up to 32 segments) tracking snow depth, area-weighted road-clearing percentage,
  salt coverage, priority corridor readiness (hospital/arterial), and pass counts.
- **Dispatch Missions & Route Planner**: up to 8 dispatch missions (hospital
  corridor, arterial sweep, storm emergency, salt run) with time limits, storm
  re-accumulation ticks, payout credits, and greedy priority-first +
  nearest-neighbor route planning.
- **Checksummed Binary Snapshot**: deterministic little-endian binary save and
  fail-closed restore guarded by magic, version, length, and 64-bit `zcontract`
  digest checksum.
- **Winter Vehicle Audio Bridge**: integrates `zvehicleaudio` (diesel engine,
  transmission whine, snow tire crunch/rumble, vehicle wind) and `zsoundworld`
  (2-room cab/street acoustic portal with window aperture and outdoor storm
  emitter) with procedural turbo whistle, hydraulic pump/relief, steel-on-asphalt
  blade scrape, reverse backup beeper, snow/slush tire hiss, and storm wind howl.

Apache-2.0. See [LICENSE](LICENSE).
