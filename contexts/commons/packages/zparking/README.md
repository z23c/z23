# zparking

Caller-owned stalls for curbside, driveway, garage and lot parking.

Each stall stores a world center in metres, a heading in radians, a length
and width, zone policy and a live state (free, reserved, occupied or blocked).
Each `x`, `y` and `z` coordinate in a stall registration or nearest-stall
query must be finite and within ±1e9 m, inclusive.
Search returns the nearest free stall that fits the vehicle and allows its
permit, accessible and charger rules. Equal distances keep the lower stall id.

A reservation is exclusive and expires when its timeout is reached. Parking accepts a
free stall or the same vehicle's reservation. A vehicle holds one stall at a
time. Leaving releases it. Blocking makes a free stall unavailable for parking
and reservations. Unblocking returns it to free.

With `ZPK_TIME_LIMITED`, overstay starts once parked time exceeds `max_stay_s`.
A zero limit allows zero elapsed time and flags overstay after any positive
parked time. A rejected call leaves the lot unchanged.
