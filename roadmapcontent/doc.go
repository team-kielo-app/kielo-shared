// Package roadmapcontent describes roadmap lesson_content for the OpenAPI spec.
//
// The types are spec-only: services keep moving lesson_content as raw JSON (the
// engine owns the stored shape) and declare these types on the route so every
// generated client shares one definition of a step. The producer pads every step
// with empty arrays, so no schema here closes its object.
package roadmapcontent
