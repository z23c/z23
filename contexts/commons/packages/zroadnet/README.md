# zroadnet

Caller-owned city routing, intersection control, parking and scheduled transit.
Allocate the network and route workspace in long-lived storage. The network
copies the city road topology. Keep the initialized network at a stable address
while signals or parking reference it, and serialize changes and queries.

- Each street contributes lanes in the permitted directions. Routes minimize
  running time at lane speed limits plus live delays. Internal graph links
  each cost one microsecond to meet the graph's positive-weight requirement.
  General traffic avoids bus-only lanes. Turn restrictions, individual lane
  closures and road closures apply to subsequent searches.
- Bind one signal controller to each controlled intersection. Green admits one
  vehicle at a time to the shared conflict zone. All-red holds until that vehicle
  leaves. The pedestrian window is protected by all-red clearance before and
  after it. Use positive time steps up to 0.25 seconds.
- Curbside and lot stalls attach to road offsets. Nearest-stall lookup measures
  geometric distance and skips occupied stalls and road closures. A vehicle
  can reserve one stall, mark it parked, and release it with the same handle.
- Each bus or tram line has one scheduled vehicle. Stop IDs refer to city
  nodes. Travel times and minimum dwells constrain the departure timetable.
  The vehicle waits for scheduled departures, exchanges passengers while
  stopped, and returns to its first stop each loop.

The app and golden test exercise the same deterministic scenario with nine
intersections, a blocked arterial, two signal cycles, eight stalls and a
four-stop bus loop.
