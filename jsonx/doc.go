// Package jsonx encodes Go values as JSON the way the generated OpenAPI specs
// describe them: a nil slice is [] and a nil map is {}, never null.
//
// encoding/json writes a nil slice or map as null. The spec generator declares
// a slice or map field without omitempty as a required, non-null array or
// object, so a repository that builds its result with `var x []T` plus append
// breaks the contract whenever the result is empty. Serializer (installed as
// echo.Echo.JSONSerializer) and Encode (for plain net/http and chi writers)
// close that gap in one place.
//
// A nil collection is left as null when the field
//   - carries omitempty or omitzero (the key is dropped or the author chose),
//   - is tagged kielo:"nullable" (the spec declares it nullable),
//   - is json:"-" (never encoded),
//   - is a pointer (*[]T, *map[K]V: nil means absent),
//   - is []byte or json.RawMessage (not a collection on the wire),
//   - belongs to a type with its own MarshalJSON or MarshalText (not descended).
//
// Normalization is copy-on-write and never mutates its input, so values shared
// across goroutines (response caches) stay untouched.
//
// Adoption: set `e.JSONSerializer = jsonx.Serializer{}` on the service's echo
// instance (before routes are served), and in a net/http or chi handler replace
// json.NewEncoder(w).Encode(v) with jsonx.Encode(w, v). Raw c.JSONBlob
// forwards are not touched. Tag a field kielo:"nullable" when null on the wire
// is the intended answer; the OpenAPI generator then declares it nullable.
package jsonx
