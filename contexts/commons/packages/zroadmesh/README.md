# zroadmesh

Generate road geometry, collision, vehicle routes, and pedestrian triangles from
one road network. The generator uses caller-owned output and scratch buffers
and can be called independently for each chunk of a world.

## Specify the network

Supply an open spline and a city edge for each segment. Coordinates, station
lengths, and widths are in metres. Y points up. Station is distance along the
3D spline, and positive lateral offset follows the tangent crossed with world
up. Positive roll raises that side. Each city edge supplies its node IDs,
physical lane count, and speed. The spline supplies its actual length. A
two-way road needs at least one lane in each direction. Expand coarse
single-lane two-way topology edges into explicit directional lanes before
passing them to the generator.

The intersection descriptor connects three or four trimmed spline ends to
one city node. Aim each mouth inward and bring its deck to the junction height
with level pitch and zero roll at the endpoint. Leave room for the fillet and
sidewalk between mouths. A positive crosswalk width reserves a transverse
strip at each mouth with sidewalks and lowers the curbs across that strip.
Allocate enough approach length for the reserved strips and the road between
them.

With a terrain grid, the generator compares the design spline height with
terrain at each span midpoint. A difference strictly above the clearance
creates a bridge span, and a difference strictly below the negative clearance
creates a tunnel span. A smaller gap keeps the span at grade. Terrain
following blends toward the terrain inside the clearance and fades out at
junction ends. Grade skirts meet terrain beside the deck. Bridge spans report
pier endpoints. Tunnel spans emit an open-ended liner and report the portal
opening centroid, orientation, and clear dimensions. The caller can use the
span and portal records when cutting openings into the terrain. Choose a
station step small enough to resolve the site's terrain and the curve's inner
offsets.

## Consume the outputs

Allocate typed, disjoint arrays and pass them in `zrm_output`. A failed
generation sets every output count to zero. A successful one writes the mesh
and builds a bounds tree with one leaf per road span or junction and one
fewer branch than leaves.

- Submit the counted vertices and indexed triangles to the renderer. Their
  tags identify the surface material and the enclosing road structure.
- Use `zrm_sample_surface` for height and the upward face normal. The query
  checks the same deck triangles the renderer receives. It returns the
  highest deck when road levels overlap in plan.
- Follow each directed lane's waypoints and cumulative distances. Junction
  connectors name their inbound and outbound lane IDs. Shared junction
  pavement has no single lane ID because turning routes can overlap.
- Use the projected sidewalk and crosswalk triangles as walkable polygons.
  Clip and partition them into the navigation mesh's tiles before attachment
  where they cross tile boundaries, preserving shared edges. The fixture
  routes from a junction sidewalk in one tile across the shared mouth edge
  and over the crosswalk in the adjacent tile.

The app and tests share a three-road fixture with a banked curve, valley
bridge, hillside tunnel, and a walkable junction crosswalk. The app prints a
deterministic digest of the generated results.
