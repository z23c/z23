# zinteriorstream

An ISO C23 scheduler for streaming detailed building interiors. The caller owns
the registry, command arrays, sort workspace, and interior assets.

1. Register buildings in ascending ID order. Supply the exterior bounds,
   full interior byte cost, and up to eight entry or viewing portals per building.
2. Each frame, supply observer position and velocity in metres and metres per
   second. Update each portal's line of sight from the current view, including
   occlusion. An open door or transparent window inside the exit radius can
   request a load if it is visible. Entry portals also request loads by proximity
   to the path from the current position to the predicted position, including
   while closed.
3. Start the returned loads in order. Report proxy readiness and then full
   readiness using the original command. Use the proxy for provisional display.
   Admit a player or NPC when the interior is ready and set occupancy before
   letting the scheduler consider the interior for eviction.
4. Handle the returned cancellation and eviction commands asynchronously.
   Acknowledge completion after discarding the corresponding asset data and
   stopping any associated I/O. Keep outstanding commands until completion.

Player occupancy takes first priority, followed by NPC occupancy and visible
open portals. Equal-priority requests prefer the nearest portal. The exit
radius keeps loaded and in-flight interiors through the hysteresis band.
Outside that radius, departures are ordered by lowest priority, then oldest
last-needed frame at equal distance. Both kinds of occupancy pin the interior.

The byte limit includes full reservations for proxies, in-flight loads, and
pending releases. The per-frame throttle limits new loads. Budget deferrals
count requests that the planner considers but cannot fit while a load slot is
available. The full and prefetch counts reflect the current lifecycle states.
An interior in the process of eviction denies new occupancy until the host can
load it again. Serialize calls and host updates to each world.
