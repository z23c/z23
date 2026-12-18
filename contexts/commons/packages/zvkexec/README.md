# zvkexec

Caller-owned C23 render-graph compilation, exact hazard barriers, transient memory intervals, pipeline-state caching, typed command streams, and deterministic offscreen execution with reversed-Z depth.

The CPU device verifies layouts and synchronization while rasterizing caller-provided color and depth targets. A neutral runtime entry point and caller-provided loader hooks can probe an explicitly named host graphics driver without making driver availability a requirement.
