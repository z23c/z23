# Citywide traffic routing

The network holds intersections, directed road segments and explicit turn rules
in caller-owned arrays. Supply a separate edge for each direction of a two-way
road. The one-way flag describes the road, and every edge is traversed only in
its declared direction. A reserved lane can be represented as a parallel edge
with a class mask. An empty edge mask admits no classes. An absent turn rule
allows the maneuver with zero penalty. A turn rule with an empty mask forbids
the maneuver for all classes.

Route queries return edge IDs in traversal order and total travel time in
seconds, including turn penalties. All coordinates and lengths are in metres.
Live density is a fraction in [0, 1]. Set the network capacity to the normalized
density where the volume-delay curve adds 15% to free-flow travel time.
At twice capacity the curve adds 240%. Update densities and closures between
queries. Concurrent queries can share a read-only network with separate
workspace and route buffers.

The search tracks each arrival edge so turn legality depends on the actual
approach. Its Euclidean lower bound uses the highest network speed and scales
down if an edge is shorter than its endpoint distance. Equal search scores
prefer the smaller arrival edge ID. Supply nodes and edges in strictly
increasing ID order and turn rules in strictly increasing order by incoming
then outgoing edge ID. Each query checks these orders before binary lookup.

Provide one workspace entry per node and edge. A route buffer as large as the
edge array can hold any result. A smaller buffer works if it fits the selected
route. Invalid data, insufficient capacity and unreachable destinations leave
the route object and edge buffer unchanged. A successful same-node query
returns an empty route with zero travel time.

The lane-change check uses zero-based lane indices and bumper gaps in metres.
The front threshold uses ego speed and the rear threshold uses the follower's
closing speed. Equality at either threshold is allowed. Use a large finite gap
when there is no vehicle on that side.
