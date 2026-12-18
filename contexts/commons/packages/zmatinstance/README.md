# zmatinstance

Share one material template among many scene objects. Each instance inherits
from a template or another instance and stores one sparse record per overridden
property. At most eight instances may appear between an object and its template.
A zero texture ID represents an unbound texture.

Initialize a pool with caller-owned arrays for templates, instances, and override
records. Size the override array for the total number of active overridden
properties across all instances. Use the pool operations to manage its entries
and serialize access to the pool. Handles are valid within their pool lifetime,
and a slot retires when its generation is exhausted.

Replace the template state with `zmi_template_update` to advance the template
epoch. Subsequent resolutions see inherited changes immediately. Clear an
override to inherit the current parent value. Destroy descendants before their
parents.

Collect dirty instance handles once per frame. New instances and instances
whose effective values changed are returned in ascending slot order. A change
masked by an override leaves that branch clean. Changes that are later reverted
within the same frame still count as changes. An undersized list leaves the
whole collection pending for a retry.

Use the 64-bit content hash to sort resolved materials into batches. It covers
all PBR values and texture IDs, including unbound textures, with signed zeros
encoded identically. Compare resolved values when confirming a hash match
before sharing a descriptor set.
